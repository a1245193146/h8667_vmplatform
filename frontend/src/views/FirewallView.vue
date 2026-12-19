<script setup lang="ts">
// 防火墙管理（阶段三）：看板 / 主机 / 规则 / 策略申请。
// 红线沿用：页面纯查库；关防火墙/删规则/回滚/审批仅管理员；
// 删除保护双保险（AUTO-ITOPS- 前缀校验在规则引擎里，前端不再拦一道）。
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import * as echarts from 'echarts'
import { api } from '../api/client'
import { useUserStore } from '../stores/user'
import CaveatDrawer from '../components/CaveatDrawer.vue'

const user = useUserStore()
const tab = ref('dashboard')

// ---------------------------------------------------------------- 看板

const dash = ref<any>(null)
const trendEl = ref<HTMLDivElement>()
let trendChart: echarts.ECharts | null = null

async function loadDash() {
  try {
    dash.value = await api.get<any>('/api/v1/firewall/dashboard/')
    nextTick(renderTrend)
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

function renderTrend() {
  const t = dash.value?.trend_24h || []
  if (!trendEl.value || !t.length) return
  if (!trendChart) trendChart = echarts.init(trendEl.value)
  trendChart.setOption({
    tooltip: { trigger: 'axis' },
    legend: { data: ['阻断 DROP', '放行 ALLOW'], top: 0, textStyle: { fontSize: 11 } },
    grid: { left: 48, right: 14, top: 28, bottom: 26 },
    xAxis: { type: 'category', data: t.map((x: any) => x.hour), axisLabel: { fontSize: 10, interval: 3 } },
    yAxis: { type: 'value' },
    series: [
      { name: '阻断 DROP', type: 'bar', stack: 'e', itemStyle: { color: '#f56c6c' }, data: t.map((x: any) => x.drop) },
      { name: '放行 ALLOW', type: 'bar', stack: 'e', itemStyle: { color: '#67c23a' }, data: t.map((x: any) => x.allow) },
    ],
  })
}

const topEntries = (k: string) => (dash.value?.top?.[k] || []) as Array<[string, number]>

// ---------------------------------------------------------------- 主机

const hosts = ref<any[]>([])
const hostsTotal = ref(0)
const hostsPage = ref(1)
const fStatus = ref('')
const fQ = ref('')
const loadingHosts = ref(false)

const HOST_STATUS_TYPE: Record<string, string> = {
  on: 'success', off: 'danger', partial: 'warning', unknown: 'info',
}

async function loadHosts() {
  loadingHosts.value = true
  try {
    const d = await api.get<any>(
      `/api/v1/firewall/hosts/?page=${hostsPage.value}&status=${fStatus.value}&q=${encodeURIComponent(fQ.value)}`,
    )
    hosts.value = d.items
    hostsTotal.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    loadingHosts.value = false
  }
}

async function collectHost(h: any) {
  try {
    const d = await api.post<any>(`/api/v1/firewall/hosts/${h.id}/collect/`)
    ElMessage.success(d.message || '采集任务已提交')
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function toggleFirewall(h: any, op: 'enable' | 'disable') {
  const label = op === 'enable' ? '开启' : '关闭'
  try {
    await ElMessageBox.confirm(
      `${label} ${h.hostname}（${h.ip}）的防火墙？${op === 'enable' ? '开启前会先下发管理通道保护规则。' : '关闭防火墙是高危操作，仅管理员可执行。'}`,
      `${label}防火墙`,
      { type: op === 'disable' ? 'error' : 'warning', confirmButtonText: `确认${label}` },
    )
  } catch {
    return
  }
  try {
    const d = await api.post<any>(`/api/v1/firewall/hosts/${h.id}/firewall/`, { op })
    d.message ? ElMessage.success(d.message) : ElMessage.warning('已提交')
    setTimeout(loadHosts, 3000)
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function syncHosts() {
  try {
    await api.post('/api/v1/firewall/hosts/sync/')
    ElMessage.success('主机同步任务已提交，稍后刷新查看')
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

// ---------------------------------------------------------------- 规则

const rules = ref<any[]>([])
const rulesTotal = ref(0)
const rulesPage = ref(1)
const frStatus = ref('')
const frSource = ref('')
const frQ = ref('')

const RULE_STATUS_TYPE: Record<string, string> = {
  active: 'success', pending_deploy: 'warning', deploy_failed: 'danger',
  recycle_candidate: 'warning', recycled: 'info', deleted: 'info',
}

async function loadRules() {
  try {
    const d = await api.get<any>(
      `/api/v1/firewall/rules/?page=${rulesPage.value}&status=${frStatus.value}&source=${frSource.value}&q=${encodeURIComponent(frQ.value)}`,
    )
    rules.value = d.items
    rulesTotal.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function removeRule(r: any) {
  try {
    await ElMessageBox.confirm(
      `删除规则 ${r.rule_name}（${r.host_name}）？仅本系统生成的 AUTO-ITOPS- 规则可删，人工规则会被拒绝。`,
      '删除规则', { type: 'error', confirmButtonText: '删除' },
    )
  } catch {
    return
  }
  try {
    const d = await api.post<any>(`/api/v1/firewall/rules/${r.id}/remove/`)
    ElMessage.success(d.message)
    loadRules()
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function rollbackRule(r: any) {
  try {
    await ElMessageBox.confirm(`回滚规则 ${r.rule_name}？`, '回滚规则', { type: 'warning' })
  } catch {
    return
  }
  try {
    const d = await api.post<any>(`/api/v1/firewall/rules/${r.id}/rollback/`)
    ElMessage.success(d.message)
    loadRules()
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

// ---------------------------------------------------------------- 策略申请

const freqs = ref<any[]>([])
const freqsTotal = ref(0)
const freqsStatus = ref('pending')
const newDialog = ref(false)
const newForm = ref({
  host: '', application: '', program: '', direction: 'Outbound', protocol: 'TCP',
  remote_address: '', remote_port: '', reason: '', is_temporary: false, expire_days: 30,
})
const submittingReq = ref(false)

const REQ_STATUS_TYPE: Record<string, string> = {
  pending: 'warning', approved: 'success', rejected: 'danger', deployed: 'success',
  deploy_failed: 'danger',
}

async function loadReqs() {
  try {
    const d = await api.get<any>(`/api/v1/firewall/requests/?status=${freqsStatus.value}`)
    freqs.value = d.items
    freqsTotal.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function submitRequest() {
  if (!newForm.value.host || !newForm.value.application || !newForm.value.reason) {
    ElMessage.warning('主机、应用名称、申请原因必填')
    return
  }
  submittingReq.value = true
  try {
    const d = await api.post<any>('/api/v1/firewall/requests/new/', newForm.value)
    ElMessage.success(`策略申请 #${d.id} 已提交，等待管理员审批`)
    newDialog.value = false
    freqsStatus.value = 'pending'
    loadReqs()
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    submittingReq.value = false
  }
}

async function reviewReq(r: any, op: 'approve' | 'reject') {
  if (op === 'reject') {
    try {
      const { value } = await ElMessageBox.prompt('请填写驳回原因', '驳回申请', {
        inputValidator: (v: string) => (v && v.trim().length >= 2 ? true : '原因至少 2 个字'),
      })
      await doReview(r, op, value.trim())
    } catch { /* 取消 */ }
    return
  }
  try {
    await ElMessageBox.confirm(
      `批准 ${r.applicant} 的申请：${r.application}（${r.host_name} ${r.direction} ${r.protocol} → ${r.remote_address}:${r.remote_port || 'any'}）？批准后立即下发到主机。`,
      '审批确认', { type: 'warning', confirmButtonText: '批准并下发' },
    )
  } catch {
    return
  }
  await doReview(r, op, '')
}

async function doReview(r: any, op: string, reason: string) {
  try {
    const d = await api.post<any>(`/api/v1/firewall/requests/${r.id}/review/`, {
      op, reject_reason: reason,
    })
    d.message ? ElMessage.success(d.message) : ElMessage.success('已处理')
    loadReqs()
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

function onTab(name: string) {
  if (name === 'dashboard') loadDash()
  if (name === 'hosts') loadHosts()
  if (name === 'rules') loadRules()
  if (name === 'requests') loadReqs()
  if (name === 'comms') loadComms()
  if (name === 'audit') loadAudit()
  if (name === 'tasks') loadTasks()
}

// ---------------------------------------------------------------- 通信关系 / 审计 / 任务（收尾阶段补齐）

const comms = ref<any[]>([])
const commsTotal = ref(0)
const commsPage = ref(1)
const fcHost = ref('')
const fcApp = ref('')
const RISK_TYPE: Record<string, string> = { low: 'success', medium: 'warning', high: 'danger' }

async function loadComms() {
  try {
    const d = await api.get<any>(
      `/api/v1/firewall/communications/?page=${commsPage.value}` +
        `&host=${encodeURIComponent(fcHost.value)}&app=${encodeURIComponent(fcApp.value)}`,
    )
    comms.value = d.items
    commsTotal.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

const auditRows = ref<any[]>([])
const auditTotal = ref(0)
const auditPage = ref(1)
const faQ = ref('')

async function loadAudit() {
  try {
    const d = await api.get<any>(
      `/api/v1/firewall/audit/?page=${auditPage.value}&q=${encodeURIComponent(faQ.value)}`,
    )
    auditRows.value = d.items
    auditTotal.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

const taskRows = ref<any[]>([])
const taskTotal = ref(0)
const taskPage = ref(1)
const TASK_STATUS_TYPE: Record<string, string> = {
  success: 'success', failed: 'danger', timeout: 'warning',
  pending: 'info', running: 'primary',
}

async function loadTasks() {
  try {
    const d = await api.get<any>(`/api/v1/firewall/tasks/?page=${taskPage.value}`)
    taskRows.value = d.items
    taskTotal.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

// 主机详情抽屉：规则全量 + 最近 DROP 事件（镜像旧 host_detail）
const hostDetailOpen = ref(false)
const hostDetail = ref<any>(null)

async function openHostDetail(h: any) {
  hostDetailOpen.value = true
  try {
    hostDetail.value = await api.get<any>(`/api/v1/firewall/hosts/${h.id}/detail/`)
  } catch (e: any) {
    ElMessage.error(e.message)
    hostDetailOpen.value = false
  }
}

const hostOptions = computed(() => hosts.value.map((h: any) => ({ value: h.id, label: `${h.hostname}（${h.ip}）` })))

onMounted(() => {
  loadDash()
  loadHosts()
})
onBeforeUnmount(() => {
  trendChart?.dispose()
  trendChart = null
})
</script>

<template>
  <div class="fw">
    <el-tabs v-model="tab" @tab-change="onTab">
      <!-- 看板 -->
      <el-tab-pane label="监控看板" name="dashboard">
        <template v-if="dash">
          <div class="kpi-row">
            <div class="glass-card kpi">
              <div class="kpi-num">{{ dash.host_summary.total }}</div>
              <div class="muted">纳管主机（开 {{ dash.host_summary.on }} / 关 {{ dash.host_summary.off }} / 部分 {{ dash.host_summary.partial }}）</div>
            </div>
            <div class="glass-card kpi">
              <div class="kpi-num" style="color: var(--c-down)">{{ dash.today.drop }}</div>
              <div class="muted">今日阻断</div>
            </div>
            <div class="glass-card kpi">
              <div class="kpi-num" style="color: var(--c-up)">{{ dash.today.allow }}</div>
              <div class="muted">今日放行</div>
            </div>
            <div class="glass-card kpi">
              <div class="kpi-num" style="color: var(--c-warn)">{{ dash.risk.external_comms }}</div>
              <div class="muted">外网通信关系</div>
            </div>
            <div class="glass-card kpi">
              <div class="kpi-num">{{ dash.rules.total }}</div>
              <div class="muted">规则（自动 {{ dash.rules.auto }} · 临期 {{ dash.rules.expiring }}）</div>
            </div>
          </div>
          <div class="glass-card" style="margin-top: 14px">
            <div class="headline-row">
              <h3 class="card-title" style="margin: 0">24 小时阻断/放行趋势</h3>
              <CaveatDrawer :sections="[{
                title: '口径',
                items: [
                  '看板数据纯查库，绝不实时调 Ansible；采集每 30 分钟一轮，数字截至最近一轮采集。',
                  `风险口径：外网通信按 RFC1918+内网段判定；敏感端口含 135/139/445/3389/5985/5986。`,
                  `主机「陈旧」= 最近采集超过 1 小时（当前 ${dash.host_summary.stale} 台）。`,
                ],
              }]" />
            </div>
            <div ref="trendEl" style="height: 260px" />
          </div>
          <el-row :gutter="14" style="margin-top: 14px">
            <el-col v-for="(label, k) in { hosts: 'TOP 主机', ports: 'TOP 端口', ips: 'TOP 目标 IP', apps: 'TOP 应用' } as any"
                    :key="k" :xs="12" :lg="6">
              <div class="glass-card topcard">
                <h4 class="sec-title">{{ label }}</h4>
                <div v-for="[name, n] in topEntries(k)" :key="name" class="toprow">
                  <span class="topname">{{ name || '—' }}</span>
                  <el-tag size="small" effect="plain">{{ n }}</el-tag>
                </div>
                <div v-if="!topEntries(k).length" class="muted">近 24h 无数据</div>
              </div>
            </el-col>
          </el-row>
        </template>
      </el-tab-pane>

      <!-- 主机 -->
      <el-tab-pane label="主机" name="hosts">
        <div class="glass-card">
          <div class="query-row">
            <el-select v-model="fStatus" style="width: 130px" @change="hostsPage = 1; loadHosts()">
              <el-option value="" label="全部状态" />
              <el-option value="on" label="已开启" />
              <el-option value="off" label="已关闭" />
              <el-option value="partial" label="部分开启" />
              <el-option value="unknown" label="未知" />
            </el-select>
            <el-input v-model="fQ" placeholder="主机名 / IP" style="width: 180px" clearable
                      @keyup.enter="hostsPage = 1; loadHosts()" />
            <el-button @click="hostsPage = 1; loadHosts()">筛选</el-button>
            <el-button type="primary" plain @click="syncHosts">从 inventory 同步</el-button>
          </div>
          <el-table :data="hosts" size="small" v-loading="loadingHosts">
            <el-table-column prop="hostname" label="主机" min-width="120" />
            <el-table-column prop="ip" label="IP" width="130" />
            <el-table-column prop="os_version" label="系统" min-width="110" show-overflow-tooltip />
            <el-table-column prop="department" label="部门" min-width="100" show-overflow-tooltip />
            <el-table-column label="防火墙" width="90" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="HOST_STATUS_TYPE[row.firewall_status] || 'info'" disable-transitions>
                  {{ row.firewall_status_display }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="在线" width="64" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.is_online ? 'success' : 'info'" effect="plain" disable-transitions>
                  {{ row.is_online ? '在线' : '离线' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="last_collection_time" label="最近采集" width="140" />
            <el-table-column label="操作" width="260" fixed="right">
              <template #default="{ row }">
                <el-button size="small" @click="openHostDetail(row)">详情</el-button>
                <el-button size="small" @click="collectHost(row)">采集</el-button>
                <el-button v-if="row.firewall_status !== 'on'" size="small" type="success"
                           @click="toggleFirewall(row, 'enable')">开启</el-button>
                <el-button v-if="row.firewall_status === 'on' && user.isAdmin" size="small" type="danger"
                           @click="toggleFirewall(row, 'disable')">关闭</el-button>
              </template>
            </el-table-column>
          </el-table>
          <el-pagination layout="total, prev, pager, next" :total="hostsTotal" :page-size="20"
                         :current-page="hostsPage"
                         @current-change="(p: number) => { hostsPage = p; loadHosts() }" class="pager" />
        </div>
      </el-tab-pane>

      <!-- 规则 -->
      <el-tab-pane label="规则" name="rules">
        <div class="glass-card">
          <div class="query-row">
            <el-select v-model="frStatus" style="width: 130px" @change="rulesPage = 1; loadRules()">
              <el-option value="" label="全部状态" />
              <el-option v-for="(l, v) in RULE_STATUS_TYPE" :key="v" :value="v" :label="l" />
            </el-select>
            <el-select v-model="frSource" style="width: 110px" @change="rulesPage = 1; loadRules()">
              <el-option value="" label="全部来源" />
              <el-option value="auto" label="自动学习" />
              <el-option value="request" label="申请审批" />
              <el-option value="manual" label="人工" />
              <el-option value="imported" label="采集同步" />
            </el-select>
            <el-input v-model="frQ" placeholder="规则/程序/主机" style="width: 170px" clearable
                      @keyup.enter="rulesPage = 1; loadRules()" />
            <el-button @click="rulesPage = 1; loadRules()">筛选</el-button>
          </div>
          <el-table :data="rules" size="small">
            <el-table-column prop="rule_name" label="规则名" min-width="170" show-overflow-tooltip />
            <el-table-column prop="display_name" label="应用" min-width="110" show-overflow-tooltip />
            <el-table-column prop="host_name" label="主机" min-width="100" show-overflow-tooltip />
            <el-table-column label="方向/协议" width="100" align="center">
              <template #default="{ row }">{{ row.direction === 'Inbound' ? '入' : '出' }} / {{ row.protocol }}</template>
            </el-table-column>
            <el-table-column label="目标" min-width="140" show-overflow-tooltip>
              <template #default="{ row }">{{ row.remote_address }}{{ row.remote_port ? ':' + row.remote_port : '' }}</template>
            </el-table-column>
            <el-table-column label="状态" width="86" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="RULE_STATUS_TYPE[row.status] || 'info'" disable-transitions>
                  {{ row.status_display }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="命中" width="76" align="center">
              <template #default="{ row }">
                {{ row.hit_count }}
                <div class="muted">{{ row.last_hit_time ? row.last_hit_time.slice(5) : '' }}</div>
              </template>
            </el-table-column>
            <el-table-column prop="expire_at" label="到期" width="140" />
            <el-table-column v-if="user.isAdmin" label="操作" width="140" fixed="right">
              <template #default="{ row }">
                <el-button size="small" type="danger" @click="removeRule(row)">删除</el-button>
                <el-button size="small" @click="rollbackRule(row)">回滚</el-button>
              </template>
            </el-table-column>
          </el-table>
          <el-pagination layout="total, prev, pager, next" :total="rulesTotal" :page-size="20"
                         :current-page="rulesPage"
                         @current-change="(p: number) => { rulesPage = p; loadRules() }" class="pager" />
        </div>
      </el-tab-pane>

      <!-- 策略申请 -->
      <el-tab-pane label="策略申请" name="requests">
        <div class="glass-card">
          <div class="query-row">
            <el-select v-model="freqsStatus" style="width: 130px" @change="loadReqs">
              <el-option value="" label="全部状态" />
              <el-option v-for="(l, v) in REQ_STATUS_TYPE" :key="v" :value="v" :label="l" />
            </el-select>
            <el-button type="primary" @click="newDialog = true">新建申请</el-button>
          </div>
          <el-table :data="freqs" size="small">
            <el-table-column prop="id" label="#" width="64" />
            <el-table-column prop="applicant" label="申请人" width="90" />
            <el-table-column prop="application" label="应用" min-width="110" show-overflow-tooltip />
            <el-table-column prop="host_name" label="主机" min-width="100" show-overflow-tooltip />
            <el-table-column label="规则" min-width="150" show-overflow-tooltip>
              <template #default="{ row }">
                {{ row.direction === 'Inbound' ? '入站' : '出站' }} {{ row.protocol }} → {{ row.remote_address }}{{ row.remote_port ? ':' + row.remote_port : '' }}
              </template>
            </el-table-column>
            <el-table-column label="临时" width="90" align="center">
              <template #default="{ row }">
                <el-tag v-if="row.is_temporary" size="small" type="warning" effect="plain">
                  {{ row.expire_days }}天
                </el-tag>
                <span v-else class="muted">长期</span>
              </template>
            </el-table-column>
            <el-table-column label="状态" width="86" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="REQ_STATUS_TYPE[row.status] || 'info'" disable-transitions>
                  {{ row.status_display }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="created_at" label="申请时间" width="140" />
            <el-table-column v-if="user.isAdmin" label="操作" width="140" fixed="right">
              <template #default="{ row }">
                <template v-if="row.status === 'pending'">
                  <el-button size="small" type="success" @click="reviewReq(row, 'approve')">批准</el-button>
                  <el-button size="small" type="danger" @click="reviewReq(row, 'reject')">驳回</el-button>
                </template>
              </template>
            </el-table-column>
          </el-table>
          <div v-if="freqs.length" class="muted" style="margin-top: 8px">
            驳回原因在详情列展开可见；批准即建规则并立即下发到主机。
          </div>
        </div>
      </el-tab-pane>

      <!-- 次级页：内容渲染在 tabs 下方（共享 glass-card 布局） -->
      <el-tab-pane label="通信关系" name="comms" />
      <el-tab-pane label="审计" name="audit" />
      <el-tab-pane label="任务" name="tasks" />
    </el-tabs>

    <!-- 通信关系 / 审计 / 任务：收尾阶段补齐的次级页 -->
    <div v-if="tab === 'comms'" class="glass-card" style="margin-top: 14px">
      <div class="query-row">
        <h3 class="card-title" style="margin: 0">通信关系</h3>
        <el-input v-model="fcHost" placeholder="主机名/IP" style="width: 160px" clearable
                  @keyup.enter="commsPage = 1; loadComms()" />
        <el-input v-model="fcApp" placeholder="程序" style="width: 160px" clearable
                  @keyup.enter="commsPage = 1; loadComms()" />
        <el-button @click="commsPage = 1; loadComms()">筛选</el-button>
        <span class="muted">采集自主机连接快照与事件关联，每 30 分钟刷新</span>
      </div>
      <el-table :data="comms" size="small">
        <el-table-column prop="host" label="主机" min-width="100" show-overflow-tooltip />
        <el-table-column prop="program" label="程序" min-width="160" show-overflow-tooltip>
          <template #default="{ row }">{{ row.program || row.process_name || '（未知）' }}</template>
        </el-table-column>
        <el-table-column prop="protocol" label="协议" width="64" align="center" />
        <el-table-column label="方向" width="56" align="center">
          <template #default="{ row }">{{ row.direction === 'inbound' ? '入' : '出' }}</template>
        </el-table-column>
        <el-table-column label="目标" min-width="150">
          <template #default="{ row }">{{ row.remote_ip }}:{{ row.remote_port }}</template>
        </el-table-column>
        <el-table-column label="风险" width="70" align="center">
          <template #default="{ row }">
            <el-tag size="small" :type="RISK_TYPE[row.risk_level] || 'info'" disable-transitions>
              {{ { low: '低', medium: '中', high: '高' }[row.risk_level] || row.risk_level }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="hit_count" label="出现" width="66" align="center" />
        <el-table-column prop="last_seen" label="最近" width="140" />
      </el-table>
      <el-pagination layout="total, prev, pager, next" :total="commsTotal" :page-size="20"
                     :current-page="commsPage"
                     @current-change="(p: number) => { commsPage = p; loadComms() }" class="pager" />
    </div>

    <div v-if="tab === 'audit'" class="glass-card" style="margin-top: 14px">
      <div class="query-row">
        <h3 class="card-title" style="margin: 0">操作审计</h3>
        <el-input v-model="faQ" placeholder="操作人/对象/动作" style="width: 180px" clearable
                  @keyup.enter="auditPage = 1; loadAudit()" />
        <el-button @click="auditPage = 1; loadAudit()">筛选</el-button>
      </div>
      <el-table :data="auditRows" size="small">
        <el-table-column prop="created_at" label="时间" width="150" />
        <el-table-column prop="username" label="操作人" width="100" />
        <el-table-column prop="action" label="动作" width="130" />
        <el-table-column prop="host" label="主机" min-width="100" />
        <el-table-column prop="object_repr" label="对象" min-width="170" show-overflow-tooltip />
        <el-table-column label="结果" width="76" align="center">
          <template #default="{ row }">
            <el-tag size="small" :type="row.result === 'success' ? 'success' : 'danger'" disable-transitions>
              {{ row.result === 'success' ? '成功' : '失败' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="detail" label="说明" min-width="170" show-overflow-tooltip />
      </el-table>
      <el-pagination layout="total, prev, pager, next" :total="auditTotal" :page-size="20"
                     :current-page="auditPage"
                     @current-change="(p: number) => { auditPage = p; loadAudit() }" class="pager" />
    </div>

    <div v-if="tab === 'tasks'" class="glass-card" style="margin-top: 14px">
      <div class="query-row">
        <h3 class="card-title" style="margin: 0">Ansible 任务留痕</h3>
        <el-button size="small" @click="loadTasks">刷新</el-button>
      </div>
      <el-table :data="taskRows" size="small">
        <el-table-column prop="id" label="#" width="70" />
        <el-table-column prop="created_at" label="时间" width="150" />
        <el-table-column prop="playbook" label="Playbook" min-width="200" show-overflow-tooltip />
        <el-table-column label="状态" width="90" align="center">
          <template #default="{ row }">
            <el-tag size="small" :type="TASK_STATUS_TYPE[row.status] || 'info'" disable-transitions>
              {{ row.status }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="task_ref" label="任务号" min-width="150" show-overflow-tooltip />
      </el-table>
      <el-pagination layout="total, prev, pager, next" :total="taskTotal" :page-size="20"
                     :current-page="taskPage"
                     @current-change="(p: number) => { taskPage = p; loadTasks() }" class="pager" />
    </div>

    <!-- 主机详情抽屉 -->
    <el-drawer v-model="hostDetailOpen" title="主机详情" size="620px">
      <template v-if="hostDetail">
        <el-descriptions :column="2" size="small" border>
          <el-descriptions-item label="主机">{{ hostDetail.host.hostname }}</el-descriptions-item>
          <el-descriptions-item label="IP">{{ hostDetail.host.ip }}</el-descriptions-item>
          <el-descriptions-item label="防火墙">{{ hostDetail.host.firewall_status_display }}</el-descriptions-item>
          <el-descriptions-item label="最近采集">{{ hostDetail.host.last_collection_time || '—' }}</el-descriptions-item>
        </el-descriptions>
        <h4 class="sec-title" style="margin-top: 14px">规则（{{ hostDetail.rules.length }} 条，含待回收）</h4>
        <el-table :data="hostDetail.rules" size="small" max-height="300">
          <el-table-column prop="rule_name" label="规则名" min-width="170" show-overflow-tooltip />
          <el-table-column label="目标" min-width="130" show-overflow-tooltip>
            <template #default="{ row }">{{ row.remote_address }}{{ row.remote_port ? ':' + row.remote_port : '' }}</template>
          </el-table-column>
          <el-table-column label="状态" width="86" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="RULE_STATUS_TYPE[row.status] || 'info'" disable-transitions>
                {{ row.status_display }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="hit_count" label="命中" width="60" align="center" />
        </el-table>
        <h4 class="sec-title" style="margin-top: 14px">最近 DROP 事件（{{ hostDetail.drop_events.length }} 条）</h4>
        <el-table :data="hostDetail.drop_events" size="small" max-height="300">
          <el-table-column prop="timestamp" label="时间" width="150" />
          <el-table-column label="来源 → 目标" min-width="200">
            <template #default="{ row }">
              {{ row.src_ip }}:{{ row.src_port }} → {{ row.dst_ip }}:{{ row.dst_port }}
            </template>
          </el-table-column>
          <el-table-column prop="protocol" label="协议" width="60" align="center" />
          <el-table-column prop="process_name" label="程序" min-width="120" show-overflow-tooltip />
        </el-table>
      </template>
    </el-drawer>

    <!-- 新建申请 -->
    <el-dialog v-model="newDialog" title="新建防火墙策略申请" width="520px">
      <el-form label-width="90px">
        <el-form-item label="主机">
          <el-select v-model="newForm.host" filterable placeholder="选择纳管主机" style="width: 100%">
            <el-option v-for="h in hostOptions" :key="h.value" :value="h.value" :label="h.label" />
          </el-select>
        </el-form-item>
        <el-form-item label="应用名称">
          <el-input v-model="newForm.application" placeholder="如：U8 应用服务" />
        </el-form-item>
        <el-form-item label="方向 / 协议">
          <el-select v-model="newForm.direction" style="width: 120px">
            <el-option value="Outbound" label="出站" />
            <el-option value="Inbound" label="入站" />
          </el-select>
          <el-select v-model="newForm.protocol" style="width: 100px; margin-left: 8px">
            <el-option value="TCP" label="TCP" />
            <el-option value="UDP" label="UDP" />
            <el-option value="Any" label="Any" />
          </el-select>
        </el-form-item>
        <el-form-item label="目标地址">
          <el-input v-model="newForm.remote_address" placeholder="IP / 网段，留空 = Any" />
        </el-form-item>
        <el-form-item label="目标端口">
          <el-input v-model="newForm.remote_port" placeholder="如 1433，留空 = 任意" />
        </el-form-item>
        <el-form-item label="程序路径">
          <el-input v-model="newForm.program" placeholder="选填，如 C:\\app\\svc.exe" />
        </el-form-item>
        <el-form-item label="临时规则">
          <el-switch v-model="newForm.is_temporary" />
          <el-input-number v-if="newForm.is_temporary" v-model="newForm.expire_days"
                           :min="1" :max="365" style="margin-left: 12px" />
          <span v-if="newForm.is_temporary" class="muted" style="margin-left: 6px">天后自动进入回收</span>
        </el-form-item>
        <el-form-item label="申请原因">
          <el-input v-model="newForm.reason" type="textarea" :rows="3" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="newDialog = false">取消</el-button>
        <el-button type="primary" :loading="submittingReq" @click="submitRequest">提交申请</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.kpi-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; }
.kpi { text-align: center; padding: 14px 8px; }
.kpi-num { font-size: 26px; font-weight: 700; line-height: 1.3; }
.headline-row { display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px; }
.sec-title { margin: 0 0 10px; font-size: 13.5px; }
.topcard { min-height: 200px; }
.toprow { display: flex; justify-content: space-between; align-items: center; padding: 4px 0; font-size: 12.5px; }
.topname { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; margin-right: 8px; }
.query-row { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
.pager { margin-top: 12px; justify-content: flex-end; }
</style>
