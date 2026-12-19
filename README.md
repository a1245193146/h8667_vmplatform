# h8667_vmplatform — 内网虚拟化运维平台

> **2026-10-24 起全站已切换为新版前端(Vue 3 SPA,入口 `/app/`)。**
> 旧模板页面全部 302 跳转到新界面对应模块;架构与迁移记录见 [REBUILD.md](REBUILD.md)。
> 仍由旧视图服务的:`/admin/`、`/logout/`、报表 PDF/打印页(与新前端数字同源)。

## 项目简介

面向内网环境的虚拟化运维自助平台。用户通过 Web 界面提交虚拟机磁盘扩容、
域名配置、Windows 服务器授权登录、IE/Edge 受信任站点设置等运维申请，
平台对接 vCenter / Ansible / AD / WinRM 自动完成执行，并内置 SSO 单点登录
与管理员审批流程。耗时操作通过 Celery 异步执行，前端轮询任务状态。

## 功能模块

1. **磁盘扩容（resize）**：输入虚拟机 IP → 查询磁盘列表（含 datastore 剩余空间）→
   选择磁盘并填写扩容容量与原因 → 按规则自动审批或转人工审批 →
   Celery 异步执行 vCenter 磁盘扩容 + Ansible 文件系统扩容。
2. **域名配置（domain）**：申请 `*.4307.com` 域名解析与 nginx 反向代理、
   负载均衡、SSL 证书配置，管理员审批后异步执行。
3. **服务器授权登录（server_auth）**：将域账号授权登录指定服务器
   （写入 AD userWorkstations 并加入本地管理员组），提交即自动执行。
4. **受信任站点设置（trust_site）**：通过 WinRM 在域控上更新组策略，
   将域名加入用户 IE/Edge 受信任站点，提交即自动执行。

## 技术栈

- 后端：Python 3.12 + Django 6.0
- 异步任务：Celery 5 + Redis（broker / result backend）
- 数据库：MySQL（hpjx 私有引擎）
- 虚拟化：pyVmomi（vCenter API）
- 自动化：Ansible（SSH 远程调用 ansible-playbook）
- 域控/系统：ldap3、pywinrm、paramiko
- 认证：hpjx 内网 SSO（`hpjx.hpjx_sso`）
- 前端：Django 模板 + 本地 Bootstrap 5（无外部 CDN，内网离线可用）

## 防火墙自动化管理模块（firewall/）

Windows 主机防火墙"策略自动学习 + 最小权限规则 + 人工审核 + 持续监控回收"：

- **采集链**（Celery Beat 定时，页面只查库）：防火墙状态/规则/网络连接/DROP 事件，Ansible → PowerShell → 单行 JSON → 去重入库（`(host,event_hash)` 唯一 + bulk_create）
- **进程关联**：安全事件日志 5152/5156/5157（auditpol 开启）+ pfirewall.log 偏移跟踪兜底 + 连接快照 PID→程序路径→服务名
- **风险引擎**：低（内部IP+已识别程序+非敏感端口+重复出现）→ 自动生成 `AUTO-ITOPS-` 规则并下发；中（通用运行时/DB端口/程序不明）→ 人工审核；高（外部IP/敏感端口 135,139,445,3389,5985,5986）→ 禁止自动
- **防自锁红线**：启用防火墙前强制先下发"仅允许 Ansible 控制机 IP 访问 WinRM 5985/5986"保护规则
- **生命周期**：候选→审批→Ansible 下发→验证→命中监控（事件关联近似）→30天未命中/临时到期→回收候选→人工确认→删除（仅限 AUTO-ITOPS- 前缀，人工规则双重拒绝删除）
- **看板**：ECharts 24h DROP/ALLOW 趋势、TOP 主机/端口/IP/应用、策略/任务/风险 KPI（本地 echarts.min.js，无 CDN）
- **权限**：关防火墙/删规则/审批仅管理员（SSO 角色），全量审计日志（谁/何时/主机/操作/旧值/新值/Ansible任务ID/结果）

上线步骤：`python manage.py migrate` → 重启 celery worker 与 beat → 先对 1~2 台测试主机验证采集 → 按 `FW_INTERNAL_CIDRS` 配置内网网段。详见《防火墙模块可行性分析与设计.md》。

## 部署说明

依赖：

- MySQL 5.7+（库名默认 `h8667_vm_resize`）
- Redis（Celery broker / result backend）
- 可达的 vCenter、Ansible 控制机、AD 域控
- Python 3.12+

```bash
# 1. 安装依赖
pip install -r requirements.txt

# 2. 数据库迁移
python manage.py migrate

# 3. 启动 Web 服务
python manage.py runserver 0.0.0.0:8000

# 4. 启动 Celery worker（两个都要起：重执行 + 问答各一条队列，互不阻塞）
celery -A h8667_vmplatform worker -P solo -Q vmp -l info
celery -A h8667_vmplatform worker -P solo -Q vmp_fast -l info
```

> 问答（serverops.chat_reply）路由在 `vmp_fast` 队列：批量下发单次最长 30 分钟，
> 与问答共队列时会把它压住，前端只能刷新等答案。第二个 worker 只消费问答，
> 没起它问答任务会永远排队（MANUAL §8 FAQ 有排查方法）。

### 从旧版本升级（生产库已存在的情况）

旧版本的 `resize_diskresizetask` 表中 `disk_key`、`disk_label`、`drive_letter`、
`approval_status`、`approved_by`、`approved_at`、`reject_reason` 七列是**手工补建**的，
本次已补写迁移文件。升级时请按顺序执行：

```bash
# 1. 真实执行 0004：新增 datastore_name / datastore_free_gb 两列
python manage.py migrate resize 0004

# 2. 0005 是上述七列的历史漂移补录，列已存在，仅登记不执行 SQL
python manage.py migrate resize 0005 --fake

# 3. 0006 新建变更记录表 resize_changerecord
python manage.py migrate resize 0006

# 4. 确认全部 [X]
python manage.py showmigrations resize
```

> ⚠️ 注意：**不要**直接 `python manage.py migrate resize 0005 --fake`——
> 它会连带把 0004 标记为已执行而跳过建列，导致
> `Unknown column 'datastore_name' in 'field list'`。
> 若已经误执行，恢复办法：
> ```bash
> python manage.py migrate resize 0003 --fake   # 仅回退登记，不动数据
> python manage.py migrate resize 0004          # 这次真实建列
> python manage.py migrate resize 0005 --fake
> python manage.py migrate resize 0006          # 若提示表已存在则加 --fake
> ```

## 需求实现对照

| # | 需求 | 实现说明 |
|---|------|----------|
| 1 | 前端界面美化 | 模板统一重构：浅色玻璃拟态导航、功能卡片、状态徽章、分页导航、任务状态轮询 |
| 2 | 审批流程 | 对接内网 SSO，管理员（`兼职信息化管理员`角色）在审批中心批准/驳回 |
| 3 | 后台异步执行 | 申请落库为任务，Celery worker 异步执行，前端轮询 `api/task/<id>/status/` 获取进度 |
| 4 | 扩容前存储空间判断 | 提交时实时查询 datastore 剩余空间并记录到任务；执行前再次预检（含 100GB 安全预留） |
| 5 | 按申请容量自动审批 | 申请扩容量 < 200GB 且存储充足 → 自动批准并立即执行；否则转人工审批 |
| 6 | 同大小磁盘区分 | 使用 vCenter 磁盘唯一标识 `disk_key`（`scsi{controllerKey}:{unitNumber}`）精确定位，提交时后端重查覆盖防篡改 |
| 7 | 关机虚拟机扩容 | vCenter 磁盘扩容后检测电源状态，关机则跳过文件系统扩容并提示"请开机后手动扩容文件系统" |
| 8 | 快照检测 | 提交时拦截存在快照的虚拟机（不落库）；执行层保留兜底检查，发现快照即失败并提示 |

## 环境变量清单

以下配置项均可通过环境变量覆盖（默认值仅供内网开发环境使用）：

| 环境变量 | 对应配置 | 默认值 |
|----------|----------|--------|
| `VMP_SECRET_KEY` | Django `SECRET_KEY` | 内置开发密钥 |
| `VMP_DEBUG` | Django `DEBUG`（`true`/`false`） | `true` |
| `VMP_CELERY_BROKER_URL` | `CELERY_BROKER_URL` | `redis://@x.x.20.143:6379/0` |
| `VMP_CELERY_RESULT_BACKEND` | `CELERY_RESULT_BACKEND` | `redis://@x.x.20.143:6379/1` |
| `VMP_VCENTER_USERNAME` | `VCENTER_CONFIG['USERNAME']` | `administrator@vsphere.local` |
| `VMP_VCENTER_PASSWORD` | `VCENTER_CONFIG['PASSWORD']` | 内网默认密码 |
| `VMP_ANSIBLE_USERNAME` | `ANSIBLE_CONFIG['USERNAME']` | 内网默认账号 |
| `VMP_ANSIBLE_PASSWORD` | `ANSIBLE_CONFIG['PASSWORD']` | 内网默认密码 |
| `VMP_AD_PASSWORD` | `AD_CONFIG['PASSWORD']` | 内网默认密码 |
| `VMP_TRUST_SITE_PASSWORD` | `TRUST_SITE_CONFIG['PASSWORD']` | 内网默认密码 |
| `VMP_DB_PASSWORD` | `DATABASES['default']['PASSWORD']` | 内网默认密码 |
| `VMP_SSO_APP_SECRET` | `SSO_APP_SECRET` | 内网默认密钥 |
| `VMP_DEV_SSO_APP_SECRET` | `DEV_SSO_APP_SECRET` | 内网默认密钥 |
