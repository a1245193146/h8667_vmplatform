# h8667_vmplatform — 内网虚拟化运维平台

> **2026-10-24 起全站已切换为新版前端(Vue 3 SPA,入口 `/app/`)。**
> 旧模板页面全部 302 跳转到新界面对应模块;架构与迁移记录见 [REBUILD.md](REBUILD.md)。
> 仍由旧视图服务的:`/admin/`、`/logout/`、报表 PDF/打印页(与新前端数字同源)。

## 项目简介

面向内网环境的虚拟化运维自助平台。用户通过 Web 界面提交虚拟机磁盘扩容、
域名配置、Windows 服务器授权登录等运维申请，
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

## 技术栈

- 后端：Python 3.12 + Django 6.0
- 异步任务：Celery 5 + Redis（broker / result backend）
- 数据库：MySQL（hpjx 私有引擎）
- 虚拟化：pyVmomi（vCenter API）
- 自动化：Ansible（SSH 远程调用 ansible-playbook）
- 域控/系统：ldap3、pywinrm、paramiko
- 认证：hpjx 内网 SSO（`hpjx.hpjx_sso`）
- 前端：Django 模板 + 本地 Bootstrap 5（无外部 CDN，内网离线可用）

## 主机资产与 Ansible 执行（firewall/）

`firewall/` 这个包现在只保留两样公共设施。包名、应用名、表名都没改——改名要动迁移历史，
以及 `antivirus`、`opsanalysis` 两个应用对它的外键依赖。

- **主机资产表 `FirewallHost`**：杀毒、运维分析、链路看板、服务器运维共用的主机清单。
  数据来源只有一个：beat 每日 02:00 从 Ansible inventory 的 `[windows]` 组同步
  （`host-sync-inventory`）；也可在「系统管理 → 主机清单」手动同步、启用或停用某台主机。
  在线状态由链路看板每轮探活后回写。
- **Ansible 执行层**：`run_playbook`、`AnsibleTaskRecord`、playbook 增量同步，
  以及 `firewall/ansible/`、`firewall/powershell/` 下的杀毒脚本（`av_*.yml`、`Av-*.ps1`）。

**防火墙管理与受信任站点功能已于 2026-12 下线**：页面、接口、8 条 `fw-*` 定时任务、
规则下发与采集代码全部删除，旧地址（`/firewall/`、`/trustsite/`）返回 404。
数据表按运维决定**暂不删除**（防火墙 6 张业务表 + `resize_trustsitetask`），模型类保留为占位，
不会生成删表迁移；存档与后续清理见 MANUAL「下线功能的存档表」一节。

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
| `VMP_DB_PASSWORD` | `DATABASES['default']['PASSWORD']` | 内网默认密码 |
| `VMP_SSO_APP_SECRET` | `SSO_APP_SECRET` | 内网默认密钥 |
| `VMP_DEV_SSO_APP_SECRET` | `DEV_SSO_APP_SECRET` | 内网默认密钥 |
