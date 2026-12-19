# 前后端分离重构(进行中)

2026-10 定稿、动工的重构方案与施工记录。旧版 Django 模板页面在迁移完成前
全部保持可用——**绞杀者式迁移:新页面在 `/app/`,切完一个模块下线一个旧页面。**

## 架构

```
浏览器(Vue 3 SPA,挂 /app/)
   │  同域部署:SSO cookie 继续生效,无跨域、无 token 管理
Django 6
   ├── /api/v1/**(api 应用,DRF)→ 委托各 app 既有 services/serializers → MySQL
   ├── /app/(spa 应用)→ 直出 frontend 构建产物 spa/static/spa/index.html
   ├── Celery worker A:-Q vmp(重执行:扩容/批量/报表/采集)
   ├── Celery worker B:-Q vmp_fast(问答)
   └── beat 定时调度;Django admin 保留不动
```

关键决定(定稿依据见 git 历史 / 会话记录):

- **后端不重写**:models/services(约万行 vCenter/Ansible/AD/杀毒采集/LLM 对接)
  与 HTTP 层零耦合,只在其上加 DRF 薄接口层。API 层禁止写业务口径,
  一律委托既有实现——新旧两个页面读同一个函数,算不出两套数。
- **前端 Vue 3 + Vite + TypeScript + Pinia + Element Plus + ECharts**(全本地引入,无 CDN)。
- **实时用 SSE 不用 WebSocket**(阶段二问答流式时落地;现阶段看板仍是 60s 轮询)。
- **不做**:换数据库、重写 services、微服务化、collectstatic(产物走 staticfiles finder)。

## 目录

```
api/            # REST API v1(DRF):me / linkboard 看板与探活触发
spa/            # SPA 入口:/app/ 与深链兜底,直出构建产物;static/spa/ 即产物目录
frontend/       # Vue 工程(源码);node_modules 不入库,构建产物 spa/static/spa/ 入库
```

**构建产物随库分发**:内网部署机 `git pull`(或拷贝目录)即得完整前端,
部署机**零 Node 依赖**。只有改前端源码时才需要在有网机器上重新构建。

## 阶段计划与状态

| 阶段 | 内容 | 状态 |
|---|---|---|
| 一 | API 层 + SPA 骨架(登录/布局/路由)+ 链路看板首页 + 渐进披露组件 | ✅ 2026-10-24 |
| 二 | 磁盘扩容(提交/审批/历史)、serverops 控制台(问答 SSE 流式)、运维分析(影响/排查/登记/LLM) | ✅ 2026-10-24 |
| 三 | 防火墙(看板/主机/规则/申请审批)、杀毒(看板/检出/处置)、报表(列表/生成/摘要+PDF 链接)、系统管理(配置/留痕/审计) | ✅ 2026-10-24 |
| 收尾 | resize 子功能补齐(域名/授权/信任站点/变更)、fw/av 次级页补齐、旧路由 302 收编 | ✅ 2026-10-24 |
| 下线 | 防火墙管理 + 受信任站点功能整模块下线(页面/接口/8 条 beat 任务;数据表暂留),新增「系统管理 → 主机清单」,报表口径 v2 | ✅ 2026-12-19 |

## 收尾收编(2026-10-24)

- **补齐的最后一块**:磁盘扩容模块的四个子功能此前仍只在旧页(域名配置/
  服务器授权/受信任站点/变更登记),收编前已全部 SPA 化
  (/app/domain、/app/tools、/app/change);防火墙的通信关系/审计/任务/
  主机详情、杀毒的审计/任务也一并补齐。
- **302 收编层**在 `h8667_vmplatform/urls.py` 的 `LEGACY_TO_SPA`
  (admin 之后、各模块 include 之前)。旧页面整段 302 到 /app/ 对应模块,
  收藏夹不断链。用 302 而非 301:验证期内删掉对应条目即可回退。
- **刻意保留、继续由旧视图服务的**:`/admin/`、`/logout/`(SPA 在用)、
  `/reports/<id>/pdf/` 与 `/print/`(SPA 直链;完整六节版式与 PDF 与网页
  同一行存档同源,重写只有引入第二套口径的风险)、各旧 AJAX API(无害)。
- 旧模板文件保留在仓库但已不可达;稳定运行一个时期后可物理删除。

## 功能下线:防火墙管理与受信任站点(2026-12-19)

两个功能不再使用,整模块下线。数据表按运维决定**暂不删**,所以 `firewall` 包没有整个删掉。

- **删掉的**:`frontend/src/views/FirewallView.vue` 与路由 `/app/firewall`、侧边栏菜单项;
  `firewall` 的视图/序列化器/模板/URL/规则引擎/采集/事件入库/回收/审计(43 个文件);
  resize 的受信任站点表单/视图/任务/模板;8 条 `fw-*` beat 任务;相关 API 路由与 302 收编条目。
  旧地址(`/firewall/**`、`/trustsite/**`)一律 404——**刻意不跳转**:跳到别的页面会让人以为
  "功能还在,只是换了地方"。
- **留下的**:`FirewallHost`(主机资产表)、`AnsibleTaskRecord`、`run_playbook`、`playbook_sync`、
  杀毒的 playbook/脚本,以及共用的 `echarts.min.js`(报表打印页、杀毒看板、链路看板都在用)。
  应用名 `firewall` 不能改:`antivirus`、`opsanalysis` 的初始迁移依赖 `firewall.0001`,
  外键指向 `firewall.firewallhost`。
- **占位模型**:防火墙 6 张业务表与 `resize_trustsitetask` 的模型类原样保留(标了「已下线·占位」),
  不注册后台、不被读写。删掉或改动这些类会生成删表/改表迁移——确认数据可弃之前不要动。
- **新的入口**:「系统管理 → 主机清单」(`/app/sysmanage` 的一个标签页)承接主机表的查看、
  inventory 同步、启用/停用;beat 新增 `host-sync-inventory`(每日 02:00);配置分组
  `fw`(防火墙)改为 `host`(主机清单)。
- **连带改动**:链路看板不再有"观测通信"边(数据源是防火墙的通信关系采集),探活改为回写主机在线状态;
  报表口径升到 v2(防火墙四块与 F6 取消,"安全防护"维度只考核病毒防护面)。
- **部署**:`python manage.py migrate`(两个迁移都只改选项或整理配置行,不动表结构),
  然后重启 web、两个 worker、beat。详见 MANUAL §4 步骤 5 与「下线功能的存档表」。
- **回退点**:分支 `chore/offline-firewall-trustsite` 的基线提交 `e0e3ced` 是下线前的完整工作区。

## 两条重要设计记录

- **主机清单(Windows/Linux 分离的 inventory)**:控制台主机多选原来只显示
  Windows——主机资产表的 inventory 同步只收 `[windows]` 组,Linux 机器在控制机另一个 inventory 文件里。
  `GET /api/v1/serverops/hosts-linux/` 从 Linux inventory 异步补齐(首次 SSH 读、
  进程内缓存),前端挂载后合并、不阻塞首屏;失败不影响 Windows 选项与手输 IP。
- **报表详情是摘要视图**(评分/各块 KPI/建议/数据缺口),完整六节版式与图表由
  旧打印页 `/reports/<id>/print/` 承担——同一行存档、同一套数字,刻意不重写。

## 问答 SSE 流式(阶段二落地的核心升级)

```
POST /api/v1/serverops/chat/send/   落 user + pending assistant 两行,派发流式任务(vmp_fast)
     └─ Celery: serverops.chat_reply_stream
          └─ llm.chat_stream(stream=true 逐段读 vLLM)
               └─ 每个增量 RPUSH 到 Redis 列表 vmp:chat:buf:<id>(TTL 15 分钟)
GET /api/v1/serverops/chat/stream/<id>/   SSE:按序转发缓冲;完成/断流重连时重放或整段兜底
```

- **事实源是 ChatMessage 表**,Redis 只是转发通道:Redis 挂了任务照常完成落库,
  SSE 端点退化为查库整段给出——丢的只是打字机效果,不丢结果。
- 断流/刷新:前端重开 EventSource 会从缓冲第 0 条重放,打字机接着放。
- 思维链只推累计字数(`think` 事件),不推内容——过程不是结论。
- 旧模板页与旧轮询接口原样保留,两套前端读同一批表;vLLM 为 OpenAI 兼容端点,
  stream=true 原生支持,无需服务端改动。
- nginx 无需配置:SSE 响应已带 `X-Accel-Buffering: no`。

迁移一个模块的标准步骤:
1. `api/` 加接口(委托该 app 的既有 services,权限口径与旧视图一致);
2. `frontend/src/views/` 写页面,侧边栏把该项从"外链旧版"挪到 SPA 路由;
3. 旧 URL 改 302(全部用户验证新页无问题之后再做);
4. REBUILD.md 状态表更新一行。

## 开发(有网机器)

```bash
# 后端(需要 hpjx 等内网包,在能连内网的环境跑)
python manage.py runserver 0.0.0.0:8000

# 前端(另一个终端,vite dev server 已代理 /api 到 127.0.0.1:8000)
cd frontend
npm install
npm run dev        # http://localhost:5173,登录门在 /app/(直连后端则用 8000)
```

构建与提交:

```bash
cd frontend
npm run build      # 产物输出 ../spa/static/spa/(自动清空重建)
# 把 spa/static/spa/ 一起提交,部署侧即得
```

内网离线构建备选:把有网机器的 `frontend/node_modules` 打包拷入,
或 `npm ci --cache ./npm-cache` 配离线缓存;产物目录提交后部署机无需任何 npm 操作。

## 渐进披露设计规范(所有新页面必须遵守)

用户明确要求:旧版页面上成段的口径说明/披露文字不再出现在主区。分三层:

1. **结论层**——状态徽章(StatusBadge)+ 一句话结论 + 图表配色,用户第一眼只看这些;
2. **按需层**——悬浮提示(el-tooltip)、表格明细、点击展开,承载"为什么"的短说明;
3. **档案层**——统一"数据说明"抽屉(CaveatDrawer),收纳口径说明/数据缺口/截断披露全文,
   **一条不删**;PDF 出件与审计日志继续保留完整披露。

组件已落地:`frontend/src/components/StatusBadge.vue`、`CaveatDrawer.vue`。

## 注意事项

- `/app/` 登录门与旧首页同款(hpjx 跳转式 SSO);API 的 403 只会发生在会话过期,
  前端提示刷新重登,不自建登录流。
- 新增执行通道必须接 `sysmanage.ExecLog` 留痕(老规矩,api 层只做委托就不会绕开)。
- Celery 双 worker(`-Q vmp` 与 `-Q vmp_fast`)缺一不可,见 MANUAL §4/§8。
- 载荷含人工自由文本(应用名等):JSON 响应带 `X-Content-Type-Options: nosniff`,
  前端渲染只用 textContent / Vue 默认转义,不得 v-html 业务数据。
