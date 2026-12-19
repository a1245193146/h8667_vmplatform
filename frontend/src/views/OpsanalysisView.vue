<script setup lang="ts">
// 运维分析（阶段二）：影响分析 / 故障排查 / 服务登记，全程只读。
// 渲染原则与后端一致：fact/correlation/inference/suggestion 四分类绝不混淆；
// "业务影响不可评估""未采集到"如实展示，不补零不臆断。
import { onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api } from '../api/client'
import { useUserStore } from '../stores/user'
import ChatMarkdown from '../components/ChatMarkdown.vue'
import CaveatDrawer from '../components/CaveatDrawer.vue'

const tab = ref('impact')
const user = useUserStore()

// ---------------------------------------------------------------- 公共：任务轮询 + LLM 面板

function usePoll() {
  const timer = ref<number | undefined>(undefined)
  const stop = () => {
    if (timer.value) window.clearInterval(timer.value)
    timer.value = undefined
  }
  const poll = (fn: () => Promise<boolean>, ms = 2500) => {
    stop()
    timer.value = window.setInterval(async () => {
      if (await fn()) stop()
    }, ms)
  }
  return { timer, stop, poll }
}

const llmState = ref({
  running: false,
  status: 'none',
  text: '',
  error: '',
  model: '',
  latencyMs: 0,
  requestedBy: '',
})

async function runLlm(taskId: number) {
  try {
    await api.post(`/api/v1/opsanalysis/llm/${taskId}/`)
    llmState.value.running = true
    ElMessage.success('已提交模型辅助分析（仅参考意见），稍候自动刷新')
    llmPoll.poll(async () => {
      try {
        const d = await api.get<any>(`/api/v1/opsanalysis/llm/${taskId}/result/`)
        Object.assign(llmState.value, {
          status: d.status,
          text: d.text,
          error: d.error,
          model: d.model,
          latencyMs: d.latency_ms,
          requestedBy: d.requested_by,
        })
        if (d.finished) {
          llmState.value.running = false
          return true
        }
      } catch {
        /* 轮询失败继续 */
      }
      return false
    }, 3000)
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}
const llmPoll = usePoll()

// ---------------------------------------------------------------- 影响分析

const impact = usePoll()
const impactForm = ref({ ip: '', op_type: 'shutdown', os_type: '' })
const impactTask = ref<any>(null)
const impactRunning = ref(false)

const OP_LABEL: Record<string, string> = { shutdown: '关机', restart: '重启', stop_service: '停止服务' }

async function runImpact() {
  if (!impactForm.value.ip.trim()) {
    ElMessage.warning('请输入服务器 IP')
    return
  }
  impactRunning.value = true
  try {
    const data = await api.post<any>('/api/v1/opsanalysis/impact/', { ...impactForm.value })
    resetLlm()
    pollImpact(data.id)
  } catch (e: any) {
    ElMessage.error(e.message)
    impactRunning.value = false
  }
}

function resetLlm() {
  llmPoll.stop()
  llmState.value = { running: false, status: 'none', text: '', error: '', model: '', latencyMs: 0, requestedBy: '' }
}

async function pollImpact(id: number) {
  const done = await refreshImpact(id)
  if (!done) {
    impact.poll(async () => refreshImpact(id))
  }
}

async function refreshImpact(id: number): Promise<boolean> {
  try {
    impactTask.value = await api.get<any>(`/api/v1/opsanalysis/tasks/${id}/`)
  } catch (e: any) {
    ElMessage.error(e.message)
    impactRunning.value = false
    return true
  }
  if (impactTask.value.finished) {
    impactRunning.value = false
    return true
  }
  return false
}

const ia = () => impactTask.value?.analysis || {}
const ti = () => ia().technical_impact || {}

function impactCaveats() {
  const t = ti()
  const items: string[] = []
  if (t.running_services_dropped) items.push(`运行中服务列表只展示前 ${t.running_services?.length} 条，共 ${t.running_services_total} 条（丢弃 ${t.running_services_dropped}）。`)
  if (t.stopped_services_dropped) items.push(`非运行服务列表截断：共 ${t.stopped_services_total} 条，丢弃 ${t.stopped_services_dropped} 条。`)
  if (t.processes_truncated) items.push('进程列表在采集端被截断（仅计数准确）。')
  if (t.active_connections?.established_sample_truncated) items.push('ESTABLISHED 连接样本截断（计数为准，样本前 100 条）。')
  const ol = ia().os_logs || {}
  if (ol.available) items.push(`OS 日志窗口：近 ${ol.days} 日（自 ${ol.since || '—'}）。窗口外未出现不代表未发生。`)
  return items
}

// ---------------------------------------------------------------- 故障排查

const ts = usePoll()
const services = ref<any[]>([])
const tsForm = ref({ service_id: '', window_min: 30 })
const tsTask = ref<any>(null)
const tsRunning = ref(false)
const WINDOWS = [
  [15, '近15分钟'],
  [30, '近30分钟'],
  [60, '近1小时'],
  [180, '近3小时'],
]

async function loadServices() {
  try {
    const data = await api.get<any>('/api/v1/opsanalysis/services/')
    services.value = data.items || []
  } catch {
    /* 列表加载失败不阻塞 */
  }
}

async function runTs() {
  if (!tsForm.value.service_id) {
    ElMessage.warning('请选择要排查的服务')
    return
  }
  tsRunning.value = true
  try {
    const data = await api.post<any>('/api/v1/opsanalysis/troubleshoot/', {
      service_id: tsForm.value.service_id,
      window_min: tsForm.value.window_min,
    })
    resetLlm()
    const done = await refreshTs(data.id)
    if (!done) ts.poll(async () => refreshTs(data.id))
  } catch (e: any) {
    ElMessage.error(e.message)
    tsRunning.value = false
  }
}

async function refreshTs(id: number): Promise<boolean> {
  try {
    tsTask.value = await api.get<any>(`/api/v1/opsanalysis/tasks/${id}/`)
  } catch (e: any) {
    ElMessage.error(e.message)
    tsRunning.value = false
    return true
  }
  if (tsTask.value.finished) {
    tsRunning.value = false
    return true
  }
  return false
}

const ta = () => tsTask.value?.analysis || {}
const KIND_TYPE: Record<string, string> = {
  fact: 'success',
  correlation: 'warning',
  inference: 'warning',
  suggestion: 'info',
}
const KIND_TEXT: Record<string, string> = {
  fact: '事实',
  correlation: '时间关联',
  inference: '推测',
  suggestion: '建议',
}

const BAD_SIGNALS: Array<[string, string]> = [
  ['any_unreachable', '有主机不可达'],
  ['port_missing', '端口未监听'],
  ['supervisor_bad', 'supervisor 异常'],
  ['nginx_5xx', 'Nginx 5xx'],
  ['nginx_upstream_errors', 'upstream 报错'],
  ['dns_fail', 'DNS 解析失败'],
  ['app_log_missing', '应用日志缺失'],
  ['recent_reboot', '近期重启'],
]

// ---------------------------------------------------------------- 服务登记

const svcFilter = ref({ status: '', q: '' })
const svcRows = ref<any[]>([])
const svcPage = ref(1)
const svcPageSize = ref(30)
const svcTotal = ref(0)
const svcDetailOpen = ref(false)
const svcDetail = ref<any>(null)
const svcBusyId = ref<number | null>(null)
const svcDiscovering = ref(false)
const svcEditorOpen = ref(false)
const svcEditorId = ref<number | null>(null)
const svcSaving = ref(false)
const svcTableVersion = ref(0)

const SVC_WIDTH_STORE_KEY = 'opsServicesColWidths.v4'

function readSvcColWidths(): Record<string, number> {
  try {
    const raw = localStorage.getItem(SVC_WIDTH_STORE_KEY)
    const parsed = raw ? JSON.parse(raw) : {}
    const out: Record<string, number> = {}
    Object.keys(parsed || {}).forEach((key) => {
      const width = Number(parsed[key])
      if (Number.isFinite(width) && width > 0) out[key] = width
    })
    return out
  } catch {
    return {}
  }
}

const svcColWidths = ref<Record<string, number>>(readSvcColWidths())

function svcColumnWidth(key: string): string | undefined {
  const width = svcColWidths.value[key]
  return width ? `${width}px` : undefined
}

function onSvcHeaderDragEnd(newWidth: number, _oldWidth: number, column: any) {
  const key = column?.columnKey
  if (!key || !Number.isFinite(newWidth)) return
  svcColWidths.value = { ...svcColWidths.value, [key]: Math.max(40, Math.round(newWidth)) }
  try {
    localStorage.setItem(SVC_WIDTH_STORE_KEY, JSON.stringify(svcColWidths.value))
  } catch {
    /* 本地存储不可用时仍允许临时拖宽 */
  }
}

function resetSvcColumnWidths() {
  svcColWidths.value = {}
  try {
    localStorage.removeItem(SVC_WIDTH_STORE_KEY)
  } catch {
    /* ignore */
  }
  svcTableVersion.value += 1
}

type SvcFormState = {
  canonical_name: string
  aliases: string
  domains: string
  server_ips: string
  port: string
  os_type: string
  supervisor_program: string
  supervisor_group: string
  jenkins_jobs: string
  git_project: string
  nginx_roots: string
  app_log_path: string
  nginx_access_log: string
  nginx_error_log: string
  remark: string
  status: string
}

function blankSvcForm(): SvcFormState {
  return {
    canonical_name: '', aliases: '', domains: '', server_ips: '', port: '',
    os_type: 'unknown', supervisor_program: '', supervisor_group: '',
    jenkins_jobs: '', git_project: '', nginx_roots: '', app_log_path: '',
    nginx_access_log: '', nginx_error_log: '', remark: '', status: 'confirmed',
  }
}

const svcForm = reactive<SvcFormState>(blankSvcForm())

async function loadSvcList() {
  try {
    const params = new URLSearchParams({
      status: svcFilter.value.status,
      q: svcFilter.value.q,
      page: String(svcPage.value),
      page_size: String(svcPageSize.value),
    })
    const data = await api.get<any>(`/api/v1/opsanalysis/services/?${params.toString()}`)
    const total = Number(data.total || 0)
    const lastPage = Math.max(1, Math.ceil(total / svcPageSize.value))
    if (!(data.items || []).length && total > 0 && svcPage.value > lastPage) {
      svcPage.value = lastPage
      return loadSvcList()
    }
    svcRows.value = data.items || []
    svcTotal.value = total
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

function applySvcFilter() {
  svcPage.value = 1
  loadSvcList()
}

function onSvcPageSizeChange() {
  svcPage.value = 1
  loadSvcList()
}

function svcSourceBadges(row: any) {
  const sources: string[] = row.integration_sources || []
  const urls = row.source_urls || {}
  const firstDomain = (row.domains || [])[0] || ''
  const nginxHref = urls.Nginx || (firstDomain ? `http://${firstDomain}` : '')
  const gitProject = String(row.git_project || '').trim()
  const gitSsh = gitProject.match(/^git@([^:]+):(.+?)(?:\.git)?$/)
  const gitHref = urls.Git || (/^https?:\/\//i.test(gitProject)
    ? gitProject
    : (gitSsh ? `https://${gitSsh[1]}/${gitSsh[2]}` : ''))
  const out: Array<{ label: string; type: 'info' | 'primary' | 'warning' | 'success'; title: string; href?: string }> = []
  if (sources.includes('Nginx')) {
    out.push({
      label: 'Nginx',
      type: 'info',
      title: (row.domains || []).length
        ? `打开 Nginx 站点：${(row.domains || []).join('、')}`
        : '打开 Nginx 管理页面',
      href: nginxHref,
    })
  }
  if (sources.includes('Supervisor')) {
    out.push({
      label: 'Supervisor',
      type: 'primary',
      title: `打开 Supervisor：${row.supervisor_program || '面板'}`,
      href: urls.Supervisor || (row.supervisor_log_urls || []).find((x: any) => x.log)?.log,
    })
  }
  if (sources.includes('Jenkins')) {
    out.push({
      label: 'Jenkins',
      type: 'warning',
      title: `打开 Jenkins job：${row.jenkins_job || '—'}`,
      href: urls.Jenkins,
    })
  }
  if (sources.includes('Git')) {
    out.push({
      label: 'Git',
      type: 'success',
      title: `打开 Git 仓库：${row.git_project || '—'}`,
      href: gitHref,
    })
  }
  return out
}

function svcSourceLabel(row: any) {
  return row.source_display || (row.source === 'manual' ? '人工登记' : '自动发现')
}

function svcStatusLabel(row: any) {
  if (row.status_display) return row.status_display
  if (row.status === 'confirmed') return '已确认'
  if (row.status === 'excluded') return '已排除'
  return '待确认'
}

function svcSourceHint(row: any) {
  if (row.status === 'excluded') {
    return '该登记已排除：自动发现不会再重建与它相关的候选。可由管理员恢复为待确认。'
  }
  if (row.source === 'manual') {
    return '人工登记或人工合并：人工维护的字段不会被自动发现覆盖。'
  }
  if (row.status === 'confirmed') {
    return '由自动发现生成，但已经人工确认；后续自动发现不会覆盖已确认内容。'
  }
  return '自动发现生成、尚未确认；下一轮自动发现会按最新采集结果整体刷新。'
}

function openSvcDetail(row: any) {
  svcDetail.value = row
  svcDetailOpen.value = true
}

function svcRowToForm(row: any): SvcFormState {
  const jobs = Array.isArray(row.jenkins_jobs) && row.jenkins_jobs.length
    ? row.jenkins_jobs
    : (row.jenkins_job ? [row.jenkins_job] : [])
  return {
    canonical_name: row.canonical_name || '',
    aliases: (row.aliases || []).join('\n'),
    domains: (row.domains || []).join('\n'),
    server_ips: (row.server_ips || []).join('\n'),
    port: row.port ? String(row.port) : '',
    os_type: row.os_type || 'unknown',
    supervisor_program: row.supervisor_program || '',
    supervisor_group: row.supervisor_group || '',
    jenkins_jobs: jobs.join('\n'),
    git_project: row.git_project || '',
    nginx_roots: (row.nginx_roots || []).join('\n'),
    app_log_path: row.app_log_path || '',
    nginx_access_log: row.nginx_access_log || '',
    nginx_error_log: row.nginx_error_log || '',
    remark: row.remark || '',
    status: row.status === 'confirmed' ? 'confirmed' : 'candidate',
  }
}

function openCreateSvc() {
  svcEditorId.value = null
  Object.assign(svcForm, blankSvcForm())
  svcEditorOpen.value = true
}

function openEditSvc(row: any) {
  if (row.status === 'excluded') {
    ElMessage.warning('已排除的登记请先恢复，再编辑。')
    return
  }
  svcEditorId.value = row.id
  Object.assign(svcForm, svcRowToForm(row))
  svcDetailOpen.value = false
  svcEditorOpen.value = true
}

function linesOf(value: string): string[] {
  return value.split(/\r?\n/).map(line => line.trim()).filter(Boolean)
}

async function saveSvc() {
  if (!svcForm.canonical_name.trim()) {
    ElMessage.warning('请填写应用统一名')
    return
  }
  const payload = {
    ...svcForm,
    port: svcForm.port === '' ? null : Number(svcForm.port),
    aliases: linesOf(svcForm.aliases),
    domains: linesOf(svcForm.domains),
    server_ips: linesOf(svcForm.server_ips),
    jenkins_jobs: linesOf(svcForm.jenkins_jobs),
    nginx_roots: linesOf(svcForm.nginx_roots),
  }
  svcSaving.value = true
  const creating = svcEditorId.value === null
  try {
    const saved = creating
      ? await api.post<any>('/api/v1/opsanalysis/services/create/', payload)
      : await api.post<any>(`/api/v1/opsanalysis/services/${svcEditorId.value}/update/`, payload)
    ElMessage.success(creating ? `已新增人工登记「${saved.canonical_name}」` : `已保存「${saved.canonical_name}」`)
    svcEditorOpen.value = false
    if (creating) {
      svcFilter.value = { status: '', q: '' }
      svcPage.value = 1
    }
    await loadSvcList()
    const updated = svcRows.value.find((item: any) => item.id === saved.id)
    if (updated) {
      svcDetail.value = updated
      svcDetailOpen.value = true
    }
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    svcSaving.value = false
  }
}

async function runSvcDiscovery() {
  svcDiscovering.value = true
  try {
    await api.post('/api/v1/opsanalysis/discover/')
    ElMessage.success('已提交自动发现（只读），结果完成后可点“刷新”查看')
    window.setTimeout(() => {
      if (tab.value === 'services') loadSvcList()
    }, 8000)
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    svcDiscovering.value = false
  }
}

async function confirmSvc(row: any) {
  svcBusyId.value = row.id
  try {
    await api.post(`/api/v1/opsanalysis/services/${row.id}/confirm/`)
    ElMessage.success(`已确认「${row.canonical_name}」`)
    await loadSvcList()
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    svcBusyId.value = null
  }
}

async function excludeSvc(row: any) {
  if (!user.isAdmin) {
    ElMessage.warning('排除服务登记需要「兼职信息化管理员」角色')
    return
  }
  try {
    await ElMessageBox.confirm(
      `排除「${row.canonical_name}」？排除后自动发现不再生成与它相关的候选，但仍可在“已排除”筛选中恢复。`,
      '排除服务登记',
      { type: 'warning', confirmButtonText: '排除' },
    )
  } catch {
    return
  }
  svcBusyId.value = row.id
  try {
    await api.post(`/api/v1/opsanalysis/services/${row.id}/exclude/`)
    ElMessage.success(`已排除「${row.canonical_name}」`)
    if (svcDetail.value?.id === row.id) svcDetailOpen.value = false
    await loadSvcList()
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    svcBusyId.value = null
  }
}

async function restoreSvc(row: any) {
  if (!user.isAdmin) {
    ElMessage.warning('恢复被排除的登记需要「兼职信息化管理员」角色')
    return
  }
  svcBusyId.value = row.id
  try {
    await api.post(`/api/v1/opsanalysis/services/${row.id}/restore/`)
    ElMessage.success(`已恢复「${row.canonical_name}」为待确认`)
    if (svcDetail.value?.id === row.id) svcDetailOpen.value = false
    await loadSvcList()
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    svcBusyId.value = null
  }
}

function onTab(name: string) {
  if (name === 'services') loadSvcList()
}

onMounted(loadServices)
onBeforeUnmount(() => {
  impact.stop()
  ts.stop()
  llmPoll.stop()
})
</script>

<template>
  <div class="ops">
    <el-tabs v-model="tab" @tab-change="onTab">
      <!-- 影响分析 -->
      <el-tab-pane label="影响分析" name="impact">
        <div class="glass-card">
          <div class="form-row">
            <el-input
              v-model="impactForm.ip"
              placeholder="服务器 IP"
              style="width: 180px"
              @keyup.enter="runImpact"
            />
            <el-select v-model="impactForm.op_type" style="width: 130px">
              <el-option v-for="(l, v) in OP_LABEL" :key="v" :value="v" :label="`模拟${l}`" />
            </el-select>
            <el-select v-model="impactForm.os_type" style="width: 120px" clearable placeholder="系统自动判断">
              <el-option value="windows" label="Windows" />
              <el-option value="linux" label="Linux" />
            </el-select>
            <el-button type="primary" :loading="impactRunning" @click="runImpact">开始分析（只读）</el-button>
            <span class="muted">只模拟不执行：采集现场数据后给出"如果这么做会影响什么"</span>
          </div>
        </div>

        <template v-if="impactTask">
          <el-alert
            v-if="!impactTask.finished"
            type="info"
            :closable="false"
            title="正在采集与计算（只读），本页每 2.5 秒自动刷新…"
            class="gap"
          />
          <el-alert
            v-else-if="impactTask.status !== 'success'"
            type="error"
            :closable="false"
            :title="`分析失败：${impactTask.error || impactTask.status_display}`"
            class="gap"
          />
          <template v-else>
            <div class="glass-card gap">
              <div class="headline-row">
                <h3 class="card-title" style="margin: 0">
                  模拟{{ OP_LABEL[impactTask.params?.op_type] || '操作' }} · {{ impactTask.target }}
                </h3>
                <CaveatDrawer :sections="[{ title: '口径与截断', items: impactCaveats() }]" />
              </div>
              <div class="impact-basic muted">
                {{ ia().basic?.hostname || '—' }} · {{ ia().basic?.os || '' }}
                CPU {{ ia().basic?.cpu_percent ?? '—' }}%
                内存 {{ ia().basic?.mem_percent ?? '—' }}%
                开机时长 {{ ia().basic?.uptime_seconds ? Math.round(ia().basic.uptime_seconds / 3600) + ' 小时' : '—' }}
              </div>
              <el-alert
                v-if="ti().direct || ti().indirect"
                type="warning"
                :closable="false"
                class="gap-sm"
              >
                <template #title>
                  <div class="impact-text">直接影响：{{ ti().direct }}</div>
                  <div v-if="ti().indirect" class="impact-text">间接影响：{{ ti().indirect }}</div>
                </template>
              </el-alert>
              <el-alert type="info" :closable="false" class="gap-sm">
                <template #title>
                  业务影响：{{
                    ia().business_impact?.assessable === false
                      ? '不可评估（无认证/业务日志，平台不臆断）'
                      : ia().business_impact?.text || '不可评估'
                  }}
                </template>
              </el-alert>
            </div>

            <el-row :gutter="14" class="gap">
              <el-col :xs="24" :lg="12">
                <div class="glass-card">
                  <h4 class="sec-title">在跑服务（与本机关联应用优先）</h4>
                  <el-table :data="ti().running_services || []" size="small" max-height="320">
                    <el-table-column prop="name" label="服务" min-width="120" show-overflow-tooltip />
                    <el-table-column prop="status" label="状态" width="76" align="center" />
                    <el-table-column prop="start_mode" label="启动" width="76" align="center" />
                  </el-table>
                  <div v-if="ti().stopped_services?.length" class="stopped">
                    <h4 class="sec-title">设为自启但已停止（{{ ti().stopped_services_total }}）</h4>
                    <div class="stopped-tags">
                      <el-tag
                        v-for="s in ti().stopped_services.slice(0, 30)"
                        :key="s.name"
                        size="small"
                        type="warning"
                        effect="plain"
                      >{{ s.name }}</el-tag>
                    </div>
                  </div>
                </div>
              </el-col>
              <el-col :xs="24" :lg="12">
                <div class="glass-card">
                  <h4 class="sec-title">连接与会话</h4>
                  <div class="kv"><span>TCP 连接</span><b>{{ ti().active_connections?.total_tcp ?? '—' }}</b></div>
                  <div class="kv"><span>ESTABLISHED</span><b>{{ ti().active_connections?.established_count ?? '—' }}</b></div>
                  <div class="kv"><span>UDP</span><b>{{ ti().active_connections?.udp_total ?? '—' }}</b></div>
                  <div class="kv"><span>交互会话</span><b>{{ ti().active_sessions?.session_count ?? '—' }}</b></div>
                  <div v-if="ti().listen_ports" class="kv"><span>监听端口</span><b class="kv-text">{{ ti().listen_ports }}</b></div>
                  <div v-if="(ti().related_apps || []).length" class="related">
                    关联应用：
                    <el-tag v-for="a in ti().related_apps" :key="a" size="small" style="margin: 0 4px 4px 0">{{ a }}</el-tag>
                  </div>
                  <div v-if="(ti().remote_ip_top || []).length" class="related">
                    连接最多的远端：
                    <span v-for="r in ti().remote_ip_top.slice(0, 8)" :key="r.ip" class="muted" style="margin-right: 10px">
                      {{ r.ip }}（{{ r.count }}）
                    </span>
                  </div>
                </div>
                <div class="glass-card" style="margin-top: 14px">
                  <h4 class="sec-title">风险提示</h4>
                  <ul class="risk-list">
                    <li v-for="(r, i) in ia().risks || []" :key="i">{{ typeof r === 'string' ? r : r.text || JSON.stringify(r) }}</li>
                    <li v-if="!(ia().risks || []).length" class="muted">无</li>
                  </ul>
                </div>
              </el-col>
            </el-row>

            <!-- LLM 面板 -->
            <div class="glass-card gap">
              <div class="headline-row">
                <h4 class="sec-title" style="margin: 0">大模型辅助解读（仅参考意见）</h4>
                <el-button
                  size="small"
                  type="primary"
                  plain
                  :disabled="llmState.running"
                  @click="runLlm(impactTask.id)"
                >
                  {{ llmState.status === 'none' ? '让模型解读这份结果' : '再分析一次' }}
                </el-button>
              </div>
              <div v-if="llmState.running" class="muted">模型分析中（分批可能需要数分钟）…</div>
              <ChatMarkdown v-else-if="llmState.text" :text="llmState.text" />
              <el-alert v-else-if="llmState.error" type="error" :title="llmState.error" :closable="false" />
            </div>
          </template>
        </template>
      </el-tab-pane>

      <!-- 故障排查 -->
      <el-tab-pane label="故障排查" name="troubleshoot">
        <div class="glass-card">
          <div class="form-row">
            <el-select
              v-model="tsForm.service_id"
              filterable
              placeholder="选择已登记的服务"
              style="width: 280px"
            >
              <el-option
                v-for="s in services"
                :key="s.id"
                :value="s.id"
                :label="s.canonical_name + (s.status === 'candidate' ? '（待确认）' : '')"
              />
            </el-select>
            <el-select v-model="tsForm.window_min" style="width: 130px">
              <el-option v-for="[v, l] in WINDOWS" :key="v" :value="v" :label="l" />
            </el-select>
            <el-button type="primary" :loading="tsRunning" @click="runTs">开始排查（只读）</el-button>
            <span class="muted">多源信号采集 + 时间线（事实/关联/推测严格分标）</span>
          </div>
        </div>

        <template v-if="tsTask">
          <el-alert
            v-if="!tsTask.finished"
            type="info"
            :closable="false"
            title="正在采集多源信号（只读），本页每 2.5 秒自动刷新…"
            class="gap"
          />
          <el-alert
            v-else-if="tsTask.status !== 'success'"
            type="error"
            :closable="false"
            :title="`排查失败：${tsTask.error || tsTask.status_display}`"
            class="gap"
          />
          <template v-else>
            <div class="glass-card gap">
              <div class="headline-row">
                <h3 class="card-title" style="margin: 0">排查结论 · {{ tsTask.target }}</h3>
                <CaveatDrawer
                  :sections="[
                    { title: '口径', items: [
                      '时间线事件严格四分类：事实/时间关联/推测/建议，绝不把同时发生当成因果。',
                      (ta().signals?.port_unknown ? '端口状态未知（采集不完整），不做「未监听」定论。' : '端口状态来自本机实时采集。'),
                      ...(ta().signals?.os_notes || []),
                    ] },
                  ]"
                />
              </div>
              <el-alert
                :type="ta().headline?.level === '确认' ? 'error' : 'warning'"
                :closable="false"
                :title="`${ta().headline?.level || '结论'}：${ta().headline?.text || '—'}`"
              />
              <div class="signal-row">
                <el-tag
                  v-for="[key, label] in BAD_SIGNALS"
                  :key="key"
                  size="small"
                  :type="ta().signals?.[key] && (Array.isArray(ta().signals[key]) ? ta().signals[key].length : true) ? 'danger' : 'info'"
                  :effect="ta().signals?.[key] && (Array.isArray(ta().signals[key]) ? ta().signals[key].length : true) ? 'dark' : 'plain'"
                >
                  {{ label }}
                </el-tag>
              </div>
            </div>

            <div class="glass-card gap">
              <h4 class="sec-title">时间线（{{ (tsTask.timeline_events || []).length }} 条）</h4>
              <el-timeline style="padding-left: 4px">
                <el-timeline-item
                  v-for="(e, i) in tsTask.timeline_events"
                  :key="i"
                  :type="KIND_TYPE[e.kind] || 'info'"
                  :timestamp="e.ts"
                >
                  <el-tag size="small" :type="KIND_TYPE[e.kind] || 'info'" effect="plain" style="margin-right: 8px">
                    {{ e.kind_display || KIND_TEXT[e.kind] || e.kind }}
                  </el-tag>
                  {{ e.summary }}
                  <div v-if="e.source" class="muted">来源：{{ e.source }}</div>
                </el-timeline-item>
              </el-timeline>
            </div>

            <div class="glass-card gap">
              <div class="headline-row">
                <h4 class="sec-title" style="margin: 0">大模型辅助解读（仅参考意见）</h4>
                <el-button
                  size="small"
                  type="primary"
                  plain
                  :disabled="llmState.running"
                  @click="runLlm(tsTask.id)"
                >
                  {{ llmState.status === 'none' ? '让模型解读这份结果' : '再分析一次' }}
                </el-button>
              </div>
              <div v-if="llmState.running" class="muted">模型分析中（分批可能需要数分钟）…</div>
              <ChatMarkdown v-else-if="llmState.text" :text="llmState.text" />
              <el-alert v-else-if="llmState.error" type="error" :title="llmState.error" :closable="false" />
            </div>
          </template>
        </template>
      </el-tab-pane>

      <!-- 服务登记 -->
      <el-tab-pane label="服务登记" name="services">
        <div class="glass-card">
          <div class="form-row">
            <el-button type="primary" :loading="svcDiscovering" @click="runSvcDiscovery">
              运行自动发现
            </el-button>
            <el-button type="primary" plain @click="openCreateSvc">新增人工登记</el-button>
            <el-select v-model="svcFilter.status" style="width: 130px" @change="applySvcFilter">
              <el-option value="" label="全部状态" />
              <el-option value="candidate" label="待确认" />
              <el-option value="confirmed" label="已确认" />
              <el-option value="excluded" label="已排除" />
            </el-select>
            <el-input
              v-model="svcFilter.q"
              placeholder="搜索应用名/域名/IP"
              style="width: 220px"
              clearable
              @keyup.enter="applySvcFilter"
            />
            <el-button @click="applySvcFilter">筛选</el-button>
            <el-button @click="loadSvcList">刷新</el-button>
            <el-button @click="resetSvcColumnWidths">重置列宽</el-button>
          </div>
          <el-table
            :key="svcTableVersion"
            :data="svcRows"
            class="svc-table"
            border
            size="small"
            @header-dragend="onSvcHeaderDragEnd"
          >
            <el-table-column
              label="统一名"
              column-key="name"
              :width="svcColumnWidth('name')"
              min-width="150"
              show-overflow-tooltip
            >
              <template #default="{ row }">
                <el-button link type="primary" class="svc-name-btn" @click="openSvcDetail(row)">
                  {{ row.canonical_name }}
                </el-button>
              </template>
            </el-table-column>
            <el-table-column
              label="集成来源"
              column-key="integration"
              :width="svcColumnWidth('integration')"
              min-width="250"
            >
              <template #default="{ row }">
                <div class="svc-badges">
                  <template v-for="badge in svcSourceBadges(row)" :key="badge.label">
                    <a
                      v-if="badge.href"
                      :href="badge.href"
                      :title="badge.title"
                      target="_blank"
                      rel="noopener"
                      class="svc-badge-link"
                    >
                      <el-tag size="small" :type="badge.type" effect="light" disable-transitions>
                        <span class="svc-badge-src">{{ badge.label }}</span>
                      </el-tag>
                    </a>
                    <button
                      v-else
                      type="button"
                      class="svc-badge-btn"
                      :title="badge.title"
                      @click="openSvcDetail(row)"
                    >
                      <el-tag size="small" :type="badge.type" effect="light" disable-transitions>
                        <span class="svc-badge-src">{{ badge.label }}</span>
                      </el-tag>
                    </button>
                  </template>
                  <span v-if="!svcSourceBadges(row).length" class="muted">—</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column
              prop="aliases"
              label="别名"
              column-key="alias"
              :width="svcColumnWidth('alias')"
              min-width="110"
              show-overflow-tooltip
            >
              <template #default="{ row }">{{ (row.aliases || []).join('、') || '—' }}</template>
            </el-table-column>
            <el-table-column
              label="域名"
              column-key="domain"
              :width="svcColumnWidth('domain')"
              min-width="150"
              show-overflow-tooltip
            >
              <template #default="{ row }">{{ (row.domains || []).join('、') || '—' }}</template>
            </el-table-column>
            <el-table-column
              label="服务器 IP"
              column-key="ip"
              :width="svcColumnWidth('ip')"
              min-width="130"
              show-overflow-tooltip
            >
              <template #default="{ row }">{{ (row.server_ips || []).join('、') || '—' }}</template>
            </el-table-column>
            <el-table-column
              prop="port"
              label="端口"
              column-key="port"
              :width="svcColumnWidth('port')"
              min-width="74"
              align="center"
            >
              <template #default="{ row }">{{ row.port || '—' }}</template>
            </el-table-column>
            <el-table-column
              label="OS"
              column-key="os"
              :width="svcColumnWidth('os')"
              min-width="76"
            >
              <template #default="{ row }">{{ row.os_type_display || row.os_type || '未知' }}</template>
            </el-table-column>
            <el-table-column
              label="状态"
              column-key="status"
              :width="svcColumnWidth('status')"
              min-width="86"
              align="center"
            >
              <template #default="{ row }">
                <el-tag
                  size="small"
                  :type="row.status === 'confirmed' ? 'success' : row.status === 'excluded' ? 'info' : 'warning'"
                  disable-transitions
                >
                  {{ svcStatusLabel(row) }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column
              label="来源"
              column-key="source"
              :width="svcColumnWidth('source')"
              min-width="92"
              align="center"
            >
              <template #default="{ row }">
                <el-tag
                  size="small"
                  :type="row.source === 'manual' ? 'primary' : 'info'"
                  effect="plain"
                  disable-transitions
                >
                  {{ svcSourceLabel(row) }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column
              label="最近在线"
              column-key="online"
              :width="svcColumnWidth('online')"
              min-width="105"
            >
              <template #default="{ row }">
                <el-tag v-if="row.online_recent" size="small" type="success" effect="plain">
                  {{ row.online_ago_text }}
                </el-tag>
                <span v-else-if="row.last_online_at" class="muted">{{ row.online_ago_text }}</span>
                <span v-else class="muted">未知</span>
              </template>
            </el-table-column>
            <el-table-column
              label="更新时间"
              column-key="updated"
              :width="svcColumnWidth('updated')"
              min-width="140"
            >
              <template #default="{ row }"><span class="muted">{{ row.updated_at || '—' }}</span></template>
            </el-table-column>
            <el-table-column label="操作" width="200" fixed="right" :resizable="false">
              <template #default="{ row }">
                <el-button
                  v-if="row.status === 'candidate'"
                  size="small"
                  type="success"
                  :loading="svcBusyId === row.id"
                  @click="confirmSvc(row)"
                >
                  确认
                </el-button>
                <el-button
                  v-if="row.status !== 'excluded'"
                  size="small"
                  type="warning"
                  plain
                  :loading="svcBusyId === row.id"
                  @click="excludeSvc(row)"
                >
                  排除
                </el-button>
                <el-button
                  v-if="row.status === 'excluded'"
                  size="small"
                  type="primary"
                  plain
                  :loading="svcBusyId === row.id"
                  @click="restoreSvc(row)"
                >
                  恢复
                </el-button>
                <el-button size="small" link type="primary" @click="openSvcDetail(row)">详情</el-button>
              </template>
            </el-table-column>
          </el-table>
          <div v-if="svcTotal > 0" class="svc-pager">
            <el-pagination
              v-model:current-page="svcPage"
              v-model:page-size="svcPageSize"
              :total="svcTotal"
              :page-sizes="[10, 20, 30, 50, 100]"
              layout="total, sizes, prev, pager, next, jumper"
              @current-change="loadSvcList"
              @size-change="onSvcPageSizeChange"
            />
          </div>
        </div>

        <el-drawer v-model="svcDetailOpen" title="服务登记详情" size="640px">
          <template v-if="svcDetail">
            <div class="svc-detail-head">
              <div class="svc-detail-name">{{ svcDetail.canonical_name }}</div>
              <div class="svc-detail-tags">
                <el-tag
                  size="small"
                  :type="svcDetail.status === 'confirmed' ? 'success' : svcDetail.status === 'excluded' ? 'info' : 'warning'"
                >{{ svcStatusLabel(svcDetail) }}</el-tag>
                <el-tag
                  size="small"
                  :type="svcDetail.source === 'manual' ? 'primary' : 'info'"
                  effect="plain"
                >{{ svcSourceLabel(svcDetail) }}</el-tag>
              </div>
            </div>
            <el-alert :title="svcSourceHint(svcDetail)" :closable="false" type="info" class="gap-sm" />
            <div v-if="svcDetail.status !== 'excluded'" class="svc-detail-actions">
              <el-button size="small" type="primary" plain @click="openEditSvc(svcDetail)">
                编辑人工信息
              </el-button>
            </div>

            <el-descriptions :column="1" border size="small" class="gap">
              <el-descriptions-item label="统一名">{{ svcDetail.canonical_name }}</el-descriptions-item>
              <el-descriptions-item label="对外域名">{{ (svcDetail.domains || []).join('、') || '—' }}</el-descriptions-item>
              <el-descriptions-item label="服务器 / 端口">
                {{ (svcDetail.server_ips || []).join('、') || '—' }}{{ svcDetail.port ? ':' + svcDetail.port : '' }}
              </el-descriptions-item>
              <el-descriptions-item label="Supervisor 程序 / 分组">
                {{ svcDetail.supervisor_program || '—' }}{{ svcDetail.supervisor_group ? ' / ' + svcDetail.supervisor_group : '' }}
              </el-descriptions-item>
              <el-descriptions-item label="Jenkins Job">
                {{ (svcDetail.jenkins_jobs || []).join('、') || svcDetail.jenkins_job || '—' }}
              </el-descriptions-item>
              <el-descriptions-item label="Git 项目">{{ svcDetail.git_project || '—' }}</el-descriptions-item>
              <el-descriptions-item label="Nginx 站点目录">
                <div v-for="root in (svcDetail.nginx_roots || [])" :key="root"><code>{{ root }}</code></div>
                <span v-if="!(svcDetail.nginx_roots || []).length">—</span>
              </el-descriptions-item>
              <el-descriptions-item label="Nginx 访问日志">{{ svcDetail.nginx_access_log || '—' }}</el-descriptions-item>
              <el-descriptions-item label="Nginx 错误日志">{{ svcDetail.nginx_error_log || '—' }}</el-descriptions-item>
              <el-descriptions-item label="应用日志路径">{{ svcDetail.app_log_path || '—' }}</el-descriptions-item>
              <el-descriptions-item label="备注">{{ svcDetail.remark || '—' }}</el-descriptions-item>
            </el-descriptions>

            <div v-if="(svcDetail.association_evidence || []).length" class="svc-evidence">
              <h4 class="svc-block-title">自动发现关联依据</h4>
              <div v-for="(ev, idx) in svcDetail.association_evidence" :key="idx" class="svc-evidence-row">
                <div>
                  <el-tag
                    size="small"
                    :type="ev.relation === 'related' ? 'info' : ev.applied ? 'success' : 'warning'"
                    effect="plain"
                  >
                    {{ ev.relation === 'related' ? '关联后端（未合并）' : ev.applied ? '已识别' : '有歧义，未采用' }}
                  </el-tag>
                  <b>{{ ev.title || ev.rule }}</b>
                </div>
                <div class="svc-evidence-reason">{{ ev.reason }}</div>
              </div>
            </div>
            <details v-if="svcDetail.confidence" class="svc-confidence">
              <summary>原始匹配依据（自动发现留痕）</summary>
              <pre>{{ svcDetail.confidence }}</pre>
            </details>
          </template>
        </el-drawer>

        <el-drawer
          v-model="svcEditorOpen"
          :title="svcEditorId === null ? '新增人工登记' : '编辑服务登记'"
          size="640px"
        >
          <el-alert
            title="保存后来源标为“人工登记”；自动发现只补空、不覆盖你填写的内容。"
            :closable="false"
            type="info"
          />
          <el-form label-position="top" size="small" class="svc-form">
            <el-form-item label="应用统一名" required>
              <el-input v-model="svcForm.canonical_name" maxlength="128" placeholder="例如 ntx_project" />
            </el-form-item>
            <div class="svc-form-grid">
              <el-form-item label="状态">
                <el-select v-model="svcForm.status" style="width: 100%">
                  <el-option value="candidate" label="待确认" />
                  <el-option value="confirmed" label="已确认" />
                </el-select>
              </el-form-item>
              <el-form-item label="端口">
                <el-input v-model="svcForm.port" type="number" min="1" max="65535" placeholder="例如 8656" />
              </el-form-item>
              <el-form-item label="操作系统">
                <el-select v-model="svcForm.os_type" style="width: 100%">
                  <el-option value="unknown" label="未知" />
                  <el-option value="linux" label="Linux" />
                  <el-option value="windows" label="Windows" />
                </el-select>
              </el-form-item>
            </div>
            <el-form-item label="各系统别名（每行一个）">
              <el-input v-model="svcForm.aliases" type="textarea" :rows="2" />
            </el-form-item>
            <div class="svc-form-grid">
              <el-form-item label="对外域名（每行一个）">
                <el-input v-model="svcForm.domains" type="textarea" :rows="3" placeholder="nqms.4307.com" />
              </el-form-item>
              <el-form-item label="服务器 IP（每行一个）">
                <el-input v-model="svcForm.server_ips" type="textarea" :rows="3" placeholder="10.2.20.179" />
              </el-form-item>
            </div>
            <div class="svc-form-grid">
              <el-form-item label="Supervisor 程序">
                <el-input v-model="svcForm.supervisor_program" placeholder="ntx_project" />
              </el-form-item>
              <el-form-item label="Supervisor 分组">
                <el-input v-model="svcForm.supervisor_group" placeholder="ntx" />
              </el-form-item>
            </div>
            <el-form-item label="Jenkins Job（每行一个，第一个作为主 Job）">
              <el-input v-model="svcForm.jenkins_jobs" type="textarea" :rows="2" placeholder="ntx&#10;ntx_frontend" />
            </el-form-item>
            <el-form-item label="Git 项目">
              <el-input v-model="svcForm.git_project" placeholder="https://git.example/team/ntx.git" />
            </el-form-item>
            <el-form-item label="Nginx 站点目录 root（每行一个）">
              <el-input v-model="svcForm.nginx_roots" type="textarea" :rows="2" placeholder="/opt/release/ntx_project/frontend/dist" />
            </el-form-item>
            <div class="svc-form-grid">
              <el-form-item label="应用日志路径">
                <el-input v-model="svcForm.app_log_path" />
              </el-form-item>
              <el-form-item label="Nginx 访问日志">
                <el-input v-model="svcForm.nginx_access_log" />
              </el-form-item>
              <el-form-item label="Nginx 错误日志">
                <el-input v-model="svcForm.nginx_error_log" />
              </el-form-item>
            </div>
            <el-form-item label="备注">
              <el-input v-model="svcForm.remark" type="textarea" :rows="2" />
            </el-form-item>
            <div class="svc-form-actions">
              <el-button @click="svcEditorOpen = false">取消</el-button>
              <el-button type="primary" :loading="svcSaving" @click="saveSvc">保存</el-button>
            </div>
          </el-form>
        </el-drawer>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<style scoped>
.ops { display: flex; flex-direction: column; }
.form-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.gap { margin-top: 14px; }
.gap-sm { margin-top: 10px; }
.headline-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 10px; }
.impact-basic { margin-bottom: 4px; }
.impact-text { line-height: 1.7; white-space: pre-wrap; }
.sec-title { margin: 0 0 10px; font-size: 13.5px; }
.stopped { margin-top: 12px; }
.stopped-tags { display: flex; flex-wrap: wrap; gap: 4px; }
.kv { display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px dashed #eceff3; font-size: 13px; }
.kv b { font-size: 14px; }
.kv-text { white-space: pre-wrap; max-width: 60%; text-align: right; }
.related { margin-top: 10px; font-size: 12.5px; color: #5e6a7c; }
.risk-list { margin: 0; padding-left: 18px; font-size: 13px; line-height: 1.9; color: #5e6a7c; }
.signal-row { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 12px; }
.svc-name-btn { padding: 0; height: auto; font-weight: 400; }
.svc-table { width: 100%; }
.svc-badges { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; min-width: 0; }
.svc-badges :deep(.el-tag) { max-width: 100%; }
.svc-badge-src { font-weight: 500; }
.svc-badge-link { text-decoration: none; max-width: 100%; }
.svc-badge-btn { border: 0; padding: 0; background: transparent; cursor: pointer; line-height: inherit; max-width: 100%; }
.svc-badge-link:hover .el-tag,
.svc-badge-btn:hover .el-tag { text-decoration: underline; }
.svc-pager { display: flex; justify-content: flex-end; margin-top: 14px; }
.svc-detail-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.svc-detail-name { font-size: 16px; font-weight: 500; overflow-wrap: anywhere; }
.svc-detail-tags { display: flex; gap: 6px; flex: 0 0 auto; }
.svc-detail-actions { margin-top: 10px; }
.svc-form { margin-top: 16px; }
.svc-form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0 14px; }
.svc-form-actions { display: flex; justify-content: flex-end; gap: 8px; padding-top: 4px; }
.svc-block-title { margin: 16px 0 8px; font-size: 13.5px; }
.svc-evidence-row { border-top: 1px dashed #dfe4ec; padding: 9px 0; }
.svc-evidence-reason { margin-top: 5px; color: #3f4b5f; font-size: 12.5px; line-height: 1.65; }
.svc-confidence { margin-top: 16px; }
.svc-confidence summary { cursor: pointer; color: #50627a; font-size: 12.5px; }
.svc-confidence pre { margin: 8px 0 0; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 12px; line-height: 1.6; color: #5b687b; }
</style>
