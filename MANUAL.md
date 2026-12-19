# h8667_vmplatform — 部署与使用手册

> **界面变更(2026-10-24)**:全站切换为新版前端(Vue 3 SPA),入口 `/app/`(访问根路径 `/` 也会自动跳转)。
> 旧模板页面全部 302 到新界面;Django Admin(`/admin/`)、退出(`/logout/`)、报表 PDF/打印页保持原样。
> 本手册其余章节描述的**后端行为、部署步骤、Celery 双队列、FAQ 排查**全部继续适用。
>
> **功能下线(2026-12)**:防火墙管理与受信任站点两个功能已删除(页面、接口、定时任务),旧地址返回 404;
> 数据表暂留,主机清单改由「系统管理 → 主机清单」维护(§5.8)。升级步骤见 §4 步骤 5,存档说明见 §10。

## 1. 项目简介
虚拟机磁盘扩容平台 v2.0 是一个面向企业内网环境的自动化运维工具，旨在简化 vCenter 虚拟机的磁盘扩容流程。

### 功能概述
扩容主线的 8 项核心功能：
- UI 美化：基于 Bootstrap 5.3.0 打造简洁直观的用户界面。
- 审批流程：完善的申请、审批机制，确保操作可追溯。
- Celery 异步：通过异步任务处理耗时的扩容操作，避免页面卡死。
- 存储空间预检：执行扩容前自动检查物理存储剩余空间。
- 自动审批：对于小于 200GB 且资源充足的申请，系统自动批准执行。
- 磁盘区分：通过 SCSI 地址精确匹配磁盘，解决同大小磁盘的识别难题。
- 关机处理：支持关机状态下的磁盘扩容，并提供后续操作提示。
- 快照检测：自动检测虚拟机快照，存在快照时拒绝操作以保证数据安全。

除扩容主线外，平台还提供 Windows 服务器运维、防病毒数据汇总、主机清单管理、
链路看板（依赖系统探活大屏）与报表管理（区间运行/安全评估 + 可导出 PDF）。详见 §5.6～§5.8。

## 2. 系统架构
平台基于 Django 6.0 框架开发，结合 Celery 实现异步任务调度，使用 Redis 作为消息中间件。
- 核心组件：Django 6.0 + Celery + Redis + MySQL + pyVmomi + Paramiko + reportlab（报表 PDF）。
- 数据流向：用户提交申请 → 管理员/系统自动审批 → Celery 异步任务接管 → 通过 pyVmomi 调用 vCenter API 扩容虚拟磁盘 → 通过 Paramiko 远程连接 Ansible 控制节点执行文件系统扩容。
- **Celery 在 Windows 内网必须以 `-P solo` 运行**（见步骤 8）。所有耗时预算都按"单进程串行"设计。

## 3. 环境要求
- 操作系统：推荐 Linux（Ubuntu/CentOS），支持 Windows 部署。
- Python：3.12+。
- 数据库：MySQL 5.7+ 或 8.0+。
- 缓存/消息队列：Redis 6.0+。
- 基础设施：vCenter 6.7+ 环境。
- 自动化工具：Ansible 控制节点（Ubuntu 推荐）。
- 认证系统：内网 SSO 系统（依赖 hpjx 包）。

## 4. 离线部署步骤
本指南重点介绍内网环境下的离线安装流程。

### 步骤 1：拷贝项目文件
将完整的项目文件夹拷贝到内网目标服务器中。

### 步骤 2：安装 Python 依赖
进入项目根目录，通过本地安装包安装依赖。
```bash
pip install --no-index --find-links=packages/ -r requirements.txt
```
注意：当前 packages/ 目录下的 whl 文件适用于 Windows x64 和 Python 3.12 环境。如果内网服务器为 Linux，需在联网的 Linux 机器上预先下载对应版本的安装包：
```bash
pip download -d packages/ -r requirements.txt --platform manylinux2014_x86_64 --python-version 312 --only-binary=:all:
```
在 Linux 上安装 mysqlclient 之前，需确保已安装以下系统级依赖：
- CentOS/RHEL：yum install mysql-devel python3-devel gcc
- Ubuntu/Debian：apt install libmysqlclient-dev python3-dev build-essential

报表模块新增两个包，**两个都得有**：
- `reportlab`（纯 Python，`py3-none-any` 通用轮子，任何平台/版本都能装）；
- `pillow`（**不是可选依赖**，也**不是纯 Python**：`reportlab.lib.utils` 在 import 期就
  `from PIL import Image`，且轮子按 cp312/win_amd64 分平台）。离线包目录里必须放对平台的那个 whl。

漏装 pillow 的报法很有迷惑性：导入 `reports.services.pdf` 时才炸 `ImportError: No module named 'PIL'`，
也就是**运维在页面上点"导出 PDF"那一刻**才暴露。装完先自检一次，别等出事：
```bash
python -c "import reportlab, PIL; from reportlab.lib.utils import ImageReader; print('ok', PIL.__version__)"
```

### 步骤 3：安装 hpjx 包
hpjx 是公司内部 SSO 认证包，请从内网私有仓库获取并安装。

### 步骤 4：配置 settings.py
编辑 h8667_vmplatform/settings.py 文件，按实际情况填写配置：
- 数据库：DATABASES 配置中的 HOST、USER、PASSWORD、NAME。
- vCenter：VCENTER_CONFIG 中的 HOST、USERNAME、PASSWORD。
- Ansible：ANSIBLE_CONFIG 中的 HOST、USERNAME、PASSWORD、WORKDIR、PLAYBOOK 路径。
- Redis：设置 CELERY_BROKER_URL 和 CELERY_RESULT_BACKEND。
- SSO：填入 SSO_APP_ID、SSO_APP_SECRET 等。
- 安全性：生产环境下必须更改 SECRET_KEY，并将 DEBUG 设为 False，配置 ALLOWED_HOSTS。
- 报表（`REPORT_CONFIG`）与链路看板（`LINKBOARD_CONFIG`）：都能留空用默认值，
  两者都写成 `os.environ.get(...)` 的形式，改环境变量即可，不必动代码。详见 §9。

### 步骤 5：初始化数据库
```bash
python manage.py makemigrations resize
python manage.py migrate
python manage.py createsuperuser  # 按提示创建管理员账号
```
`linkboard`、`reports`、`sysmanage` 的迁移文件已随代码提交，只需 `migrate`，
**不要再对这两个 app 执行 `makemigrations`**（内网机器上手写的版本号容易和仓库里的
`0001_initial` 撞车，撞了就是 `Migration conflict` 起不来）。
新增的四张表：链路看板的拓扑与探测留痕、报表快照、系统配置覆盖项。

**2026-12 下线防火墙管理与受信任站点之后的升级**，同样只需要 `python manage.py migrate`。这次带两个迁移——
`sysmanage.0002`（配置分组 `fw` 改为 `host`，并删掉已下线配置项 `FW_INTERNAL_CIDRS` 的覆盖行）与
`firewall.0002`（主机表的后台显示名），**都只改选项、不动表结构、不删任何表**。迁移完必须重启
web、两个 worker 与 beat：8 条 `fw-*` 定时任务已从调度表删除，但调度表是进程启动时读入的，
旧的 beat 不重启会继续投递它们，旧的 worker 也还跑着已删除的采集代码。
控制机上 `playbooks/firewall/` 里防火墙自己的 playbook 与脚本（`collect_*.yml`、`deploy_rule.yml`、
`remove_rule.yml`、`enable_logging.yml`、`protect_mgmt.yml`、`set_profile.yml` 及对应的
`Collect-Fw*.ps1`、`New-FwRule.ps1`、`Remove-FwRule.ps1` 等）不再被调用，可以手动清理；
`av_*.yml`、`Av-*.ps1` 与 `sync_inventory_hosts.yml` 仍在使用，必须保留。
如果模块在现网实际启用过，各 Windows 主机上还会有它下发的东西——名为 `AUTO-ITOPS-*` 的防火墙规则、
防火墙日志与审核策略设置。平台不再维护它们，也不在下线过程中改动任何主机；需要清理时走服务器运维逐台处理。

### 步骤 6：静态文件（**不要执行 collectstatic**）
本项目刻意**没有配置 `STATIC_ROOT`**，`python manage.py collectstatic` 会直接报
`ImproperlyConfigured`。静态资源放在各应用的 `static/<app>/` 目录下，由
`django.contrib.staticfiles` 的 app finder 按 `STATIC_URL = 'static/'` 直接定位，
Bootstrap 与本页图表脚本都随代码一起分发，无需收集、无需联网。

因此：
- DEBUG=True 时 runserver 自带静态服务，开箱可用。
- DEBUG=False 时 Django 拒绝代管静态文件。内网按现状用 runserver 的，加 `--insecure`；
  前面挂了 Nginx 的，把 `/static/` 指到各 app 的 `static/` 目录（多目录，不是单一 STATIC_ROOT）。

### 步骤 7：启动 Redis
确保 Redis 服务已启动并监听配置的端口。
```bash
redis-server
```

### 步骤 8：启动 Celery Worker
开启一个新的终端窗口，启动异步任务处理器：
```bash
celery -A h8667_vmplatform worker -l info -P solo -Q vmp
```
**Windows 内网必须带 `-P solo`。** prefork（默认池）在 Windows 上没有 fork，worker 子进程起来后
连不上任务队列，表现为"页面点了没反应、任务永远 pending"，而且不报错。solo 是单进程串行，
所以任何一轮长任务都会把其他任务挡在后面——链路看板每轮探测的耗时预算、报表的区间上限，
都是按这个前提设计的，不要为了"快一点"把它改回 prefork。

`-Q vmp` 建议一直带着：这台 Redis 上还有别的项目在跑 Celery，不带 `-Q` 时 worker 会去消费
`settings.CELERY_TASK_DEFAULT_QUEUE` 指定的队列，一旦那个值被人改回默认的 `celery`，
两边就开始互抢消息（症状见 §8 的 `Received unregistered task`）。命令行写死一份是双保险。

**再开一个终端，启动第二个 worker（问答专用，必须起）：**
```bash
celery -A h8667_vmplatform worker -l info -P solo -Q vmp_fast
```
问答任务（`serverops.chat_reply`）由 `CELERY_TASK_ROUTES` 路由到独立的 `vmp_fast` 队列。
为什么拆开：主 worker 是 solo 串行，批量下发单次最长 30 分钟，报表聚合/病毒采集也动辄
几分钟——问答和它们共队列时会被压在队头，页面上"思考中"转几分钟，运维只能刷新碰运气。
两个 solo 进程各串行各的，批量再久问答也能在 10~60 秒内返回。
**忘起这个 worker 的症状**：提问后永远"思考中"，20 分钟后页面报"仍没有结果"——
排查方法见 §8 FAQ。改完路由后 web、两个 worker、beat 都要重启。

再开一个终端启动定时调度（看板探活、病毒采集、主机清单同步、留痕清理都靠它，不启则首页看板只显示上一次的结果、不再刷新）：
```bash
celery -A h8667_vmplatform beat -l info
```

### 步骤 9：启动 Django
- 开发/测试环境：
```bash
python manage.py runserver 0.0.0.0:8000
```
- 生产环境（推荐使用 gunicorn）：
```bash
pip install gunicorn
gunicorn h8667_vmplatform.wsgi:application -b 0.0.0.0:8000 -w 4
```

## 5. 功能使用说明

### 5.1 用户登录
- 系统集成内网 SSO 统一认证（hpjx 中间件）。
- 用户通过 SSO 登录后，系统自动获取用户信息（`request.SsoUserInfo`）。
- 管理员判定规则：SSO 角色（`roles_name`）中包含「兼职信息化管理员」的用户自动拥有审批权限，无需手动配置。

### 5.2 提交扩容申请
1. 访问「提交申请」页面。
2. 输入待扩容虚拟机的 IP 地址，点击「查询磁盘」。
3. 系统将调用 vCenter API 实时获取该虚拟机的磁盘状态。
4. 页面将展示所有磁盘的标签、SCSI 地址、当前容量、所属存储卷及该存储卷的剩余空间。
5. 风险预警：
   - 若检测到虚拟机存在快照，将显示红色警告，此时无法进行扩容。
   - 若虚拟机处于关机状态，将显示黄色提示，告知扩容后需手动执行文件系统调整。
6. 选择目标磁盘，输入扩容数值（限制 1-500GB）并填写原因。
7. 提交规则：
   - 申请容量 < 200GB 且物理存储空间充裕：系统自动审批通过，立即触发异步扩容。
   - 申请容量 ≥ 200GB：申请将进入人工审批队列。

### 5.3 查看历史记录
- 普通用户：仅能查看自己提交的申请记录及执行状态。
- 管理员：可查看全平台所有的申请记录。
- 功能：支持查看详细的执行日志和审批说明。

### 5.4 管理员审批
- 权限识别：管理员登录后，导航栏会显示「审批管理」菜单，并在醒目位置标注待处理任务数量。
- 操作流：
   - 批准：确认后触发后台异步任务。
   - 驳回：需填写理由，用户可在详情页查看驳回反馈。

### 5.5 任务执行流程（后台自动化）
1. Celery Worker 监听并领取任务。
2. vCenter 层面处理：
   - 校验快照状态及物理存储剩余容量。
   - 基于磁盘的 disk_key（SCSI 地址）进行精准定位，确保扩容目标准确无误。
3. 文件系统处理：
   - 若虚拟机为开机状态：自动连接 Ansible 控制节点，通过预设脚本完成系统分区扩容。
   - 若虚拟机为关机状态：仅完成 vCenter 磁盘扩容，任务标记成功并提示用户开机后处理。
4. 结果持久化：执行过程及最终结果均记录于数据库。

### 5.6 链路看板（首页 / 大屏 /linkboard/）
首页主体已替换为链路看板，各模块入口压缩成一行按钮保留；`/linkboard/` 是同一份实现的大屏版
（`resize/index.html` 里 `{% include 'linkboard/_board.html' with mode='home' %}`，两边共用，不会出现首页和大屏算出两套结果）。

- **看什么**：运维平台与被依赖系统之间的调用关系（vCenter、Ansible 控制机、Redis、MySQL、SSO、
  防病毒等），节点连线状态由最近一轮探测结果着色。
- **怎么摆**：节点不用力导向随机铺，而是按**层级**定列（列号在 `linkboard/services/topology.py` 里算，
  前端只负责摆）：从左到右是 平台自身 → 控制机与基础设施 → 控制机触达的目标 → 业务应用；
  同一列里离线排最上方，一列放不下就往右另起一列（仍在同一层级带内）。
  列号只表示"从平台沿配置声明走几跳"，不表示重要程度或流量。
- **上百台机器怎么看**：纳管主机默认按 **/24 网段折成一个点**（归桶口径同样在 `topology._bucket_of` 里算，
  前端只按后端给的串分组，不自己再切一遍 IP），点名写成 `10.3.1.0/24（70 台）`，颜色取这一片里最坏的一档
  ——有一台离线就整片显示红，不会让人以为"这段全好"。**点这个网段点才平铺**，平铺上限 `EXPAND_CAP = 60` 台，
  超出的部分仍留一个 `（其余 N 台）` 的点接边，不凭空消失；段内主机在右侧"节点明细"里仍然是一台一行，
  图少画了但明细一条不少。图下面那一行随时写着"折成几段共几台 / 超上限几台"。
  归桶只认 host + IPv4：控制机、基础设施、业务服务本来就没几个，折了反而看不清；IPv6 之类的地址不归桶、单独画。
- **不画主机之间的通信**：原来的"观测通信"虚线取自防火墙模块的通信关系采集，该模块 2026-12 下线后没有数据来源，
  图例上的开关已删除。图上只剩两种边：实线是配置声明的依赖，点线是业务归属。
- **放大到整屏**：大屏页右上有这个开关，打开后图占到约四分之三屏宽、高度贴着视口（更高的容器每列能放更多行），
  下面两块（趋势线与口径说明）收起，右侧告警与明细留在原位；首页没有这个开关。
  装不下的部分靠图的拖动与滚轮缩放看。展开过网段时会出现"收起全部网段"，点一下回到折叠视图。
- **节点明细**：每页 10 条自动循环翻页，鼠标停在列表上会暂停（读一半被翻走比不翻更讨人嫌），
  ‹ › 可手动翻；排序是全局的，所以离线的一定在第 1 页。
- **页面上不摆道理**：各模块那成段的说明文字（"这张图是什么""为什么这么算"）已从模板删掉，只留标题、数字、
  控件；必须看见的例外只有三处——"探测已停摆…不代表当前状态"、"无法判定不计入可用率"、"只读页，不下发任何变更"。
  其余解释挪到了 `title`（悬停可见）与右下角"口径与缺口"那张折叠卡（默认收起，卡名上带条数）。
  PDF 是给人当附件读的，报告正文里的口径句一句没删。
- **怎么探**：由 beat 定时投递 `linkboard.tasks.probe.probe_round_task`，在 **Ansible 控制机上批量 TCP 连接探测**
  （脚本内部 `/dev/tcp` 并行探多个 ip:port），每轮结果落库留痕。首页边缘列轮播告警与最近探测结果。
- **纳管主机的在线状态**：每轮探活后把结论回写到主机清单（`FirewallHost.is_online`），「系统管理 → 主机清单」
  与服务器运维里显示的在线/离线即来源于此。只更新**启用中**的主机；结果为"无法判定"的不改状态，
  免得一次探测失败把一批主机刷成离线。
- **节奏**：`SYS_PROBE_INTERVAL_MIN`（默认 5 分钟，环境变量 `VMP_SYS_PROBE_INTERVAL_MIN`）**只能把节奏放慢，不能加快**。
  真实上限由 settings 里 `CELERY_BEAT_SCHEDULE['lb-probe-round']` 的 `*/5` 决定——crontab 在 settings 导入期就求值了，
  而数据库里的覆盖值要等 `sysmanage.apps.ready()` 之后才有；写进 schedule 会变成"改了不生效但界面装作能改"。
  需要快于 5 分钟，只能改那行 crontab 并重启 beat。
- **它不会碰什么**：探测只是建立 TCP 连接后关闭，不发任何业务请求，永远不会打到 `/api/nginx/reload`、
  `/api/nginx/replace` 或 supervisor 的启停上；`opsanalysis` 侧全程只读。
- **读结果的正确姿势**：端口不通 ≠ 对端宕机（中间防火墙丢包同样表现为超时）。看板上"不可达"要结合
  `ProbeRun.duration_ms` 与该目标所属网段的策略来判读。
- **手动补一轮**：大屏上的"立即探活一轮"走 `lb_probe_now`。注意 worker 是 `-P solo`，手工探测会排在一个
  长任务后面，点了没立刻动通常是在排队，不是坏了。

### 5.7 报表管理（/reports/）
给向上汇报用的区间报表：选起止日期，程序自己去各业务表里算，产出一份可导 PDF 的运行/安全评估。

- **流程**：列表页填区间 →「生成报表」→ **视图只建一行 pending 并投递 Celery，立刻返回**（页面永不算账）→
  worker 跑完写入 `ReportSnapshot` → 详情页 4 秒轮询状态，定稿后六节齐全。
- **六节内容**：运行概况与综合评分、运维成效（处置量/及时率）、安全问题（病毒检出与处置、采集健康、安全操作审计）、
  稳定性与故障次数、图表（TOP 榜与趋势）、下一步建议。建议是**纯规则模板**生成的，不涉及任何 LLM 调用。
- **口径版本**：现行口径为 v2（2026-12）。防火墙管理模块下线后，防火墙防护面、网络阻断、策略卫生、
  对外暴露面四块与故障口径里的 F6（防火墙策略下发失败）一并取消，"安全防护"维度只考核病毒防护面。
  每份报表都记着自己生成时的口径版本；下线前定稿的旧报表原样保留，不按新口径重算。
- **口径纪律**：分母为 0 的指标显示`不可统计`，既不折算成 0% 也不折算成满分；状态未知的主机既不计入分子也不计入分母。
  每份报表带「数据指纹」，同一区间重复生成对不上就是数据被动过。
- **重复生成**：同区间已有定稿时默认**复用并直接跳转**，不会重复算；确实要覆盖，勾「强制重新生成」。
- **导出 PDF**：列表页与详情页的按钮只对 `status=success 且 redacted=True` 的行使能。任何未过闸的行一律拒绝出件，
  且不产出半个字节；PDF 内容与页面内容同源，不存在"页面上打码、PDF 里还原"。
- **打印**：详情页的打印视图给浏览器 Ctrl+P 用，已隐藏导航/页脚/按钮并处理分页断点。
- **脱敏是硬闸**：三层——结构闸（形状/类型）→ 模式闸（正则打码，含 `redis://:口令@host` 这类 broker 连接串）→
  已知值闸（把 `ANSIBLE_CONFIG.PASSWORD`、`OPS_LLM_CONFIG.API_KEY`、`SECRET_KEY`、数据库口令等**明文值**逐个比对，
  命中即抛错拒绝出件）。打码处数会在页面和 PDF 上显式回报，不静默。
  报表与 PDF 是这个平台**唯一的对外出口**，所以这里是零容忍位；配置页里那些凭据字段本身是只写不可读的。

### 5.8 主机清单（系统管理 → 主机清单）
`/app/sysmanage` 的「主机清单」标签页，维护全平台共用的主机资产表 `FirewallHost`（表名带 Firewall 是历史原因：
它原属防火墙模块）。杀毒的采集白名单、运维分析的资产查询、链路看板的探活清单、服务器运维的主机选择都读这张表，
它一旦失真，四处一起失真。防火墙管理功能 2026-12 下线后，这张表的维护入口就在这里。

- **数据从哪来**：只有一个来源——Ansible inventory 的 `[windows]` 组。beat 每天 02:00 自动同步
  （`host-sync-inventory`），页面上的「同步 inventory」可立即触发（提交 Celery 任务，不在请求里连控制机；
  结果看「执行留痕」，页面顶部显示最近一次同步的状态与时间）。同步只做新增与更新：inventory 里消失的主机
  **不会**被删除或自动停用，避免 inventory 的一次误读把一批主机从病毒采集与探活里摘掉。
- **启用 / 停用**（仅管理员）：停用只改标记，不从清单删除。停用后该主机退出病毒采集与链路探活，
  也不再出现在服务器运维的主机选项里。每次启停写入配置审计（谁、何时、哪台、启用↔停用）。
- **在线状态**：来自链路看板每轮探活的回写（见 §5.6），不是实时探测。
- **Linux 主机不在这张表里**：Linux 机器在控制机另一个 inventory 文件中，由服务器运维控制台打开时异步读取补齐。
- **权限**：查看需登录；同步与启停仅管理员（SSO 角色「兼职信息化管理员」）。Django Admin 里也可直接编辑，仅作兜底。

## 6. Django Admin 管理
- 路径：访问 /admin/。
- 功能：管理员可在此对扩容记录进行手动编辑、筛选或搜索。支持按 IP、申请人、磁盘标签进行检索，并提供状态过滤器。

## 7. 项目目录结构
```text
h8667_vmplatform/
├── manage.py                          # 项目管理脚本
├── requirements.txt                   # 依赖清单
├── packages/                          # 离线部署包
├── h8667_vmplatform/                  # 项目配置目录
│   ├── settings.py                    # 主配置文件（含 CELERY_BEAT_SCHEDULE / LINKBOARD_CONFIG / REPORT_CONFIG）
│   ├── urls.py                        # 全局路由
│   ├── celery.py                      # Celery 配置
│   └── wsgi.py                        # 服务入口
├── resize/                            # 磁盘扩容主线
│   ├── models.py / views.py / tasks.py / forms.py / urls.py / admin.py
│   ├── context_processors.py
│   ├── services/                      # vc_service.py、ansible_service.py 等
│   ├── static/resize/                 # Bootstrap 资源（无 collectstatic，见步骤 6）
│   └── templates/resize/              # base.html 首页在此，看板以 include 方式嵌入
├── linkboard/                         # 链路看板（§5.6）
│   ├── models.py                      # 拓扑节点/边、ProbeRun 聚合、逐目标结果
│   ├── services/                      # targets.py 目标清单、probe.py 控制机批量探测、topology.py 构图
│   ├── tasks/probe.py                 # probe_round_task（beat 定时）
│   ├── serializers.py / views.py / urls.py   # URL name 一律 lb_ 前缀
│   └── templates/linkboard/           # _board.html（首页 include 用）、board.html（大屏）
├── reports/                           # 报表管理（§5.7）
│   ├── models.py                      # ReportSnapshot（含 data/score_breakdown/advice/data_gaps/error 五个重列）
│   ├── services/                      # range.py 区间与口径、agg.py 数据块、metrics_*.py 指标、
│   │                                  # score.py 评分、advice.py 建议规则、redact.py 三层脱敏闸、
│   │                                  # pdf.py reportlab 出件、report.py 编排
│   ├── tasks.py                       # 唯一在 worker 里算账的地方
│   ├── views.py / urls.py             # URL name 一律 rp_ 前缀；视图永不算账
│   ├── static/reports/css/report.css  # 含 @media print 分页规则
│   └── templates/reports/             # report_index.html、report_detail.html（打印页复用同一份 + print_mode）
└── sysmanage/                         # 系统管理：配置白名单 EDITABLE、ExecLog 留痕、脱敏 redact.py
```
此外还有 `firewall/`（主机资产与 Ansible 执行层；包名沿用，防火墙策略功能已于 2026-12 下线，见 §10）、
`serverops/`（可写的服务器运维通道）、`opsanalysis/`（**只读**分析，禁止 reload/构建/启停 supervisor）、
`antivirus/`、`domain/`。仓库根下的 `tools/offline_verify/` 是开发机的离线验证工具，不参与部署（见 §11）。

## 8. 常见问题 (FAQ)
- Q: Celery Worker 启动后任务不执行？
  - A: 请检查 Redis 服务状态，并确认 settings.py 中的 CELERY_BROKER_URL 是否指向正确的 Redis 地址。
- Q: 任务状态长时间处于「执行中」？
  - A: 检查 Celery Worker 是否崩溃。如 Worker 正常，请查看 Worker 终端日志确认是否由于网络超时导致的任务挂起。
- Q: worker 日志里出现 `KeyError: 'linkboard.tasks.probe.probe_round_task'`（伴随 `on_task_received`、
  delivery info 里 `routing_key: 'celery'`），前端一点"立即探活一轮"就报错？
  - A: 这是**任务名没在 worker 里注册**，不是探测本身失败——消息已经进队列了，worker 认不出这个名字。
    `celery.py` 用的是 `app.autodiscover_tasks()`，它只 import `<app>.tasks` 这一个模块，所以 app 的 `tasks`
    如果是**包**，`tasks/__init__.py` 里必须把子模块带进来：`from .probe import *  # noqa: F401,F403`。
    少这一行时网页侧照样能提交（视图直接 import 了 `linkboard.tasks.probe`），worker 侧却永远收不到，
    于是 beat 的 `lb-probe-round`、`lb-purge-results` 每轮都同样失败一次。
    补上后**必须重启 worker**——注册发生在进程启动时，不重启不会自己好。
    出现 `KeyError: 'reports.tasks.generate_report_task'` 是同一个原因，看的是同一个文件。
- Q: worker 日志刷 `Received unregistered task of type 'apps.scanning.tasks.run_scan_task'`（或别的
  **本项目根本没有的任务名**），同时前端点"立即探活一轮"/"生成报表"没反应？
  - A: 先确认不是上一条：`grep -rn run_scan_task`（在本项目里搜不到）就说明这消息**不是我们发的**。
    那是同一台 Redis 上另一个项目的任务——两边都在用 Celery 的默认队列 `celery`，
    于是互相抢消息：抢到不认识的就打这条日志然后**把消息丢掉**。
    所以对方的扫描被我们吃掉，我们的探活/报表被对方吃掉，页面点了永远等不到结果。
    处置（改的是我们这边，不用动对方项目）：`settings.py` 里 `CELERY_TASK_DEFAULT_QUEUE = 'vmp'`
    （环境变量 `VMP_CELERY_QUEUE` 可改），worker 启动命令同时显式加 `-Q vmp`，
    **web、worker、beat 三个进程都要重启**——投递方和消费方必须一起换队列，只换一边就变成没人干活。
    更彻底的办法是把 broker/result 指到没人用的 Redis DB（`VMP_CELERY_BROKER_URL` 末尾的 `/0` 换个号），
    连 keyspace 都不共享。换队列后旧队列里我们自己的积压不会再被消费，页面上重点一次即可
    （探活补一轮无害，报表同区间默认复用已有那份）；**不要去 `DEL` 那个 key**——它现在是别人的队列。
- Q: 运维问答提完一直"思考中"，要刷新页面才能看到答案？
  - A: 分两种情况。
    ① **彻底卡住**（等满 20 分钟页面报"仍没有结果"）：多半是 `vmp_fast` worker 没起。问答任务
    （`serverops.chat_reply`）被 `CELERY_TASK_ROUTES` 路由到独立队列 `vmp_fast`，只有第二个 worker
    （`celery -A h8667_vmplatform worker -l info -P solo -Q vmp_fast`）在消费它；worker 不在，
    消息就一直躺在队列里，谁也写不进库。确认那个终端窗口开着、日志没有报错即可。
    ② **偶尔慢、但最终能出**：vLLM 本身负载高时思考型模型也会超过一分钟，页面会如实报已等多久，
    答案一到就自动显示，不用刷新。批量下发/报表再久也影响不到问答——它们不在一条队列上。
- Q: vCenter 连接失败？
  - A: 校验 VCENTER_CONFIG 配置。确认服务器到 vCenter 管理 IP 的 443 端口网络畅通。
- Q: 页面没有样式，排版混乱？
  - A: **不要跑 collectstatic**（本项目没有 `STATIC_ROOT`，跑了只会报 `ImproperlyConfigured`）。
    静态文件由各 app 的 `static/<app>/` 经 staticfiles finder 直接提供：DEBUG=False 下 runserver 需加 `--insecure`，
    Nginx 前置则把 `/static/` 指到各 app 的 static 目录（是多个目录，不是一个收集后的根）。
- Q: 报表详情页一直转圈、卡在"生成中"？
  - A: 三步定位：① beat 是否在跑（`lb-probe-round` 那类定时任务不刷新一轮，通常就是 beat 没起）；
    ② worker 是否带 `-P solo` 且活着；③ 列表页该行是否已变成"失败"并带了原因。
    solo 是串行的，前一个长任务没跑完，报表就会一直排队——这不是卡死。
- Q: 点"导出 PDF"提示"这份不给导出"？
  - A: 那是出件闸在起作用：该行 `redacted` 不为 True（多为手工改过库里内容、或生成中途失败留下的半成品）。
    正常处理是勾「强制重新生成」重出一份，**不要**去数据库里把 `redacted` 手改成 True——那个标记的意义就是"这份没过闸"。
- Q: 导出的 PDF 中文全是方块？
  - A: 说明回退到了 reportlab 内置的 STSong-Light，它只写字体引用、**不嵌字体文件**，阅读机器没装中文字体就成了方块。
    设 `VMP_RPT_FONT_PATH` 指向内网某个 TTF/TTC（如宋体/黑体），重启 worker 后重新导出。
    页面与 PDF 在回退发生时都会显式警告，不会悄悄出一份可能乱码的报告。
- Q: 如何将普通用户设为管理员？
  - A: 管理员权限由 SSO 角色自动判定。用户的 roles_name 中包含「兼职信息化管理员」即自动拥有审批权限，无需手动配置。如需调整，请在 SSO 系统中修改用户角色。
- Q: 环境不匹配（如 Linux 运行 Windows 包）？
  - A: 请在具有相同架构的联网 Linux 环境中重新运行 pip download 命令准备离线包。
- Q: 打开 `/firewall/…` 或 `/trustsite/…` 是 404，菜单里也找不到防火墙和受信任站点了？
  - A: 这两个功能已于 2026-12 下线，旧地址**刻意不跳转**——跳到别的页面会让人以为"功能还在，只是换了地方"。
    主机清单请到「系统管理 → 主机清单」（§5.8）；历史数据仍在库里，见 §10。
- Q: beat 或 worker 日志里还在出现 `firewall.tasks.collection.…`、`firewall.tasks.lifecycle.…` 的任务？
  - A: 说明进程还是下线前启动的。调度表是 beat 启动时读入的，不重启就会继续投递已删除的任务，
    日志表现为 `Received unregistered task`；没重启的旧 worker 则会继续跑已删除的采集代码。
    先确认 `python manage.py migrate` 已执行，再把 web、两个 worker、beat 全部重启。

## 9. 看板与报表的配置项

### 9.1 只走环境变量的（改完需重启 worker + beat）
| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `VMP_SYS_PROBE_INTERVAL_MIN` | 5 | 探活周期（分钟）。**只能放慢、不能快于** beat 的 `*/5`，理由见 §5.6 |
| `VMP_LB_MAX_TARGETS` | 256 | 单轮目标总数上限。solo 串行，一轮耗时 ≈ `ceil(N/BATCH_SIZE) × (PER_CONNECT_TIMEOUT + 0.2s)` |
| `VMP_LB_BATCH_SIZE` | 64 | 控制机脚本里一批并行开多少个 TCP 连接 |
| `VMP_LB_PER_TIMEOUT` | 2 | 单目标 TCP 连接超时（秒）；被静默丢包的目标靠它判离线 |
| `VMP_LB_SSH_TIMEOUT` | 90 | 整轮 SSH 读超时（秒），必须明显大于上面的最坏总耗时（Windows 无 SIGALRM，`time_limit` 不可靠） |
| `VMP_LB_STALE_FACTOR` | 3 | 新鲜度熔断倍数：最近一轮超过 `倍数 × 周期` 没来，整板降级为"未知"，宁可一片灰不给一片假绿 |
| `VMP_LB_RESULT_KEEP_DAYS` | 14 | 逐目标明细保留天数（聚合数不受影响）。别压到 3 天以下，否则"连续离线 N 轮"算不出来 |
| `VMP_LB_AVAIL_WINDOW_HOURS` | 24 | 看板"可用率"那一栏的统计窗口，与报表区间无关 |
| `VMP_RPT_FONT_PATH` | 空 | 中文字体 TTF/TTC 绝对路径。留空自动找宋体/黑体/雅黑，都找不到回退 STSong-Light（不嵌字体，会显式警告） |
| `VMP_RPT_BAN_WORDS` | 空 | 逗号分隔的禁区字面量，报表里出现即**拒绝出件**。内网部署时建议至少填上仓库里硬编码过的那几个口令 |

`VMP_RPT_BAN_WORDS` 存在的理由：L3 已知值闸只能从 settings 里取到登记过的凭据，而代码里还残留
写死的口令/会话值（它们不是配置项，harvest 取不到）。与其把明文抄进一个新配置（那本身又是一次扩散），
不如由管理员在部署时把它们列为禁区——不改代码、不留副本，照样硬拦。

### 9.2 报表口径里刻意**不**给网页配的
- `REPORT_CONFIG.FONT_PATH`：那等于"让网页指定一个服务端去读取的文件路径"，而能改字体的人本来就要能登服务器。
- LLM 的 `MAX_TOKENS` 一系：永远不进系统管理的可编辑白名单。
- 其余凭据类（`ANSIBLE_CONFIG.PASSWORD`、`OPS_LLM_CONFIG.API_KEY`、各口令）在配置页是**只写不可读**，
  保存后不再回显。

### 9.3 系统管理 → 配置页里可改的报表项
以下 6 项登记在 `sysmanage` 白名单（分组显示为「报表」），保存后即时生效、无需重启：

| 键 | 默认 | 口径 |
| --- | --- | --- |
| `REPORT_CONFIG.MAX_DAYS` | 370 | 统计区间上限（天）。worker 是 `-P solo` 单进程，不宜调大 |
| `REPORT_CONFIG.TOP_N` | 8 | TOP 榜取前几项（威胁名、申请人、主机各取前 N 名） |
| `REPORT_CONFIG.ADVICE_MAX` | 12 | 一份报表最多输出几条建议，超出按严重度截断，页面与 PDF 会写明截掉了几条 |
| `REPORT_CONFIG.DISPOSE_TIMELY_DAYS` | 7 | 处置及时率口径：病毒检出后 N 天内完成处置算及时 |
| `REPORT_CONFIG.ALLOW_DETAIL_IPS` | 是 | 报表里可否出现具体主机 IP / 域名 / 服务名 |
| `REPORT_CONFIG.ALLOW_APPLICANT_NAMES` | 否 | 姓名是个人信息，默认只做 TOP-N 计数、不出明细 |

注意：这些改动只影响**之后**生成的报表。已经定稿的报表把它生成那一刻的口径冻在 payload 里
（详情页"本期明细口径"就是那份快照），不会出现"改了配置，上个月的报告跟着变"。

## 10. 下线功能的存档表

防火墙管理与受信任站点功能 2026-12 下线时，运维决定**先不删表**。下面这些表留在库里，但已经没有任何代码
读写它们，后台也不显示。模型类以「已下线·占位」的形式留在源码里，只为保住表结构——**不要删改这些类**：
删掉或改动它们，下一次 `makemigrations` 就会生成删表/改表迁移，`migrate` 一执行数据就没了。

| 表 | 原用途 | 占位模型 |
| --- | --- | --- |
| `firewall_firewallevent` | 防火墙日志 / 安全事件明细（通常是最大的一张） | `firewall.models.FirewallEvent` |
| `firewall_firewallrule` | 主机防火墙规则 | `firewall.models.FirewallRule` |
| `firewall_firewallrulerequest` | 防火墙策略申请 | `firewall.models.FirewallRuleRequest` |
| `firewall_firewallauditlog` | 防火墙操作审计 | `firewall.models.FirewallAuditLog` |
| `firewall_communicationrelation` | 主机对外通信关系 | `firewall.models.CommunicationRelation` |
| `firewall_dailyfirewallstat` | 每日事件汇总 | `firewall.models.DailyFirewallStat` |
| `resize_trustsitetask` | 受信任站点设置任务 | `resize.models.TrustSiteTask` |

同一个应用里的 `firewall_firewallhost`（主机资产表）与 `firewall_ansibletaskrecord`（Ansible 任务记录）
**不在此列**，它们仍在被杀毒、运维分析、链路看板、服务器运维使用（见 §5.8）。

确认数据可弃之前，先导出一份存档（事件明细表可能很大，是否只导结构加近期数据按合规要求定）：

```bash
mysqldump -u <用户> -p <库名> \
  firewall_firewallevent firewall_firewallrule firewall_firewallrulerequest \
  firewall_firewallauditlog firewall_communicationrelation firewall_dailyfirewallstat \
  resize_trustsitetask > firewall_trustsite_archive_$(date +%F).sql
```

导出文件含内网 IP、进程路径、申请人姓名，按含敏感信息的备份同等保管。

确认可以清数据时再删表，步骤：删除上表对应的模型类 → `python manage.py makemigrations firewall resize`
（应当只生成 `DeleteModel`，出现别的操作就停下来核对）→ 先在测试库演练 → `migrate`。

整个 `firewall` 应用（连同主机资产表）目前**不能删**：`antivirus`、`opsanalysis` 的迁移依赖 `firewall.0001`，
外键指向 `firewall.firewallhost`。要删它，得先把主机资产表迁到别的应用并改写这两个应用的依赖，
是另一项独立的工作。

## 11. 离线验证（没有内网包的开发机）

平台级回归测试 `h8667_vmplatform/tests.py` 不连库、不连网络，但导入 settings 时会经过两个内网私有依赖
（数据库引擎 `hpjx.django.db.engine.mysql`、SSO 包 `hpjx.hpjx_sso`），没装它们的机器上 `manage.py` 一启动就报错。
仓库里的 `tools/offline_verify/` 是给这种情况用的启动器：用生产 settings，但数据库换成 SQLite、
Celery 换成进程内 broker，`hpjx` 用一个直接放行的替身包顶上，pyVmomi / pypsrp 等只在导入期给空壳。

在仓库根目录运行：

```bash
export PYTHONIOENCODING=utf-8            # Windows 上避免中文日志报 UnicodeEncodeError
python tools/offline_verify/vrun.py migrate --noinput                    # 先建好验证库
python tools/offline_verify/vrun.py check
python tools/offline_verify/vrun.py makemigrations --check --dry-run --noinput
python tools/offline_verify/vrun.py test h8667_vmplatform api
```

- 验证库默认在系统临时目录，不往仓库里写文件；要换位置设环境变量 `VMP_VERIFY_DB`。
- 库还没迁移时，系统管理读配置覆盖会失败并打印一段 `no such table: sysmanage_sysconfig` 的告警，
  属正常现象（命令本身仍然成功），先跑一次 `migrate` 即可。
- `makemigrations --check` 是"删功能时有没有顺手删出删表迁移"的守门员：输出必须是 `No changes detected`。
- 红线：这个目录只给开发机自测，**不连任何内网主机**，结果只能证明"能导入、能迁移、逻辑自洽"，
  证明不了采集与下发真的能跑通。部署绝不使用它，`DJANGO_SETTINGS_MODULE` 在生产环境不能指向 `vsettings`。
