<script setup lang="ts">
// 病毒检测与隔离（阶段三）：看板 + 检出事件。
// 红线沿用：留存/恢复/清理/复核仅管理员；复核是纯库同步，其余走 Celery 异步。
// 不触碰 Defender 内部隔离目录、不直接删业务原文件——按钮语义与旧页一致。
import { onMounted, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api } from '../api/client'
import { useUserStore } from '../stores/user'

const user = useUserStore()
const tab = ref('dashboard')

const dash = ref<any>(null)

async function loadDash() {
  try {
    dash.value = await api.get<any>('/api/v1/antivirus/dashboard/')
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

// ---------------------------------------------------------------- 检出列表

const items = ref<any[]>([])
const total = ref(0)
const page = ref(1)
const fStatus = ref('')
const fQstatus = ref('')
const fQ = ref('')
const loading = ref(false)

const STATUS_TYPE: Record<string, string> = {
  pending_review: 'warning', confirmed_malicious: 'danger',
  false_positive: 'info', restored: 'success', cleaned: 'success',
}
const QUAR_TYPE: Record<string, string> = {
  pending: 'info', preserved: 'success', unavailable: 'warning',
  restored: 'success', cleaned: 'info',
}

async function loadList() {
  loading.value = true
  try {
    const d = await api.get<any>(
      `/api/v1/antivirus/detections/?page=${page.value}` +
        `&status=${fStatus.value}&quarantine_status=${fQstatus.value}&q=${encodeURIComponent(fQ.value)}`,
    )
    items.value = d.items
    total.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    loading.value = false
  }
}

// 详情抽屉
const detailOpen = ref(false)
const detail = ref<any>(null)

async function openDetail(row: any) {
  detailOpen.value = true
  try {
    detail.value = await api.get<any>(`/api/v1/antivirus/detections/${row.id}/`)
  } catch (e: any) {
    ElMessage.error(e.message)
    detailOpen.value = false
  }
}

async function collectAll() {
  try {
    await api.post('/api/v1/antivirus/collect/')
    ElMessage.success('病毒事件采集任务已提交（白名单主机，断点续采），稍后刷新查看')
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

// ---------------------------------------------------------------- 管理员动作

async function preserve(row: any) {
  try {
    const d = await api.post<any>(`/api/v1/antivirus/detections/${row.id}/preserve/`)
    ElMessage.success(d.message)
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function review(row: any, op: 'confirm' | 'false_positive') {
  const label = op === 'confirm' ? '确认恶意' : '标记误报'
  let reason = ''
  try {
    const { value } = await ElMessageBox.prompt(
      `${label}：${row.threat_name || row.file_name}（${row.host_name}）？原因将写入审计。`,
      '复核', { inputPlaceholder: '复核原因（选填）', inputValue: '' },
    )
    reason = value
  } catch {
    return
  }
  try {
    const d = await api.post<any>(`/api/v1/antivirus/detections/${row.id}/review/`, { op, reason })
    ElMessage.success(d.message)
    loadList()
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function restore(row: any) {
  let reason = ''
  try {
    const { value } = await ElMessageBox.prompt(
      `把留存的副本恢复到原路径？\n${row.original_path || ''}\n必须填写原因。`,
      '恢复文件', { inputValidator: (v: string) => (v && v.trim().length >= 2 ? true : '原因至少 2 个字') },
    )
    reason = value.trim()
  } catch {
    return
  }
  try {
    const d = await api.post<any>(`/api/v1/antivirus/detections/${row.id}/restore/`, { reason })
    ElMessage.success(d.message)
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function cleanup(row: any) {
  let reason = ''
  try {
    const { value } = await ElMessageBox.prompt(
      `最终清理留存副本（只删 UNC 备份，不动业务机器）？必须填写原因。`,
      '清理副本', { inputValidator: (v: string) => (v && v.trim().length >= 2 ? true : '原因至少 2 个字') },
    )
    reason = value.trim()
  } catch {
    return
  }
  try {
    const d = await api.post<any>(`/api/v1/antivirus/detections/${row.id}/cleanup/`, { reason })
    ElMessage.success(d.message)
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

function onTab(name: string) {
  if (name === 'dashboard') loadDash()
  if (name === 'detections') loadList()
  if (name === 'audit') loadAvAudit()
  if (name === 'tasks') loadAvTasks()
}

// 审计 / 任务（收尾阶段补齐）
const auditRows = ref<any[]>([])
const auditTotal = ref(0)
const auditPage = ref(1)
const fauQ = ref('')

async function loadAvAudit() {
  try {
    const d = await api.get<any>(
      `/api/v1/antivirus/audit/?page=${auditPage.value}&q=${encodeURIComponent(fauQ.value)}`,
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

async function loadAvTasks() {
  try {
    const d = await api.get<any>(`/api/v1/antivirus/tasks/?page=${taskPage.value}`)
    taskRows.value = d.items
    taskTotal.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

onMounted(() => {
  loadDash()
  loadList()
})
</script>

<template>
  <div class="av">
    <el-tabs v-model="tab" @tab-change="onTab">
      <el-tab-pane label="统计看板" name="dashboard">
        <template v-if="dash">
          <div class="kpi-row">
            <div class="glass-card kpi">
              <div class="kpi-num">{{ dash.status?.total ?? '—' }}</div>
              <div class="muted">检出总数</div>
            </div>
            <div class="glass-card kpi">
              <div class="kpi-num" style="color: var(--c-warn)">{{ dash.status?.pending_review ?? '—' }}</div>
              <div class="muted">待复核</div>
            </div>
            <div class="glass-card kpi">
              <div class="kpi-num" style="color: var(--c-down)">{{ dash.status?.confirmed_malicious ?? '—' }}</div>
              <div class="muted">确认恶意</div>
            </div>
            <div class="glass-card kpi">
              <div class="kpi-num">{{ dash.status?.false_positive ?? '—' }}</div>
              <div class="muted">标记误报</div>
            </div>
            <div class="glass-card kpi">
              <div class="kpi-num">{{ dash.status?.restored ?? '—' }}</div>
              <div class="muted">已恢复</div>
            </div>
            <div class="glass-card kpi">
              <div class="kpi-num">{{ dash.status?.cleaned ?? '—' }}</div>
              <div class="muted">已清理</div>
            </div>
          </div>
          <el-row :gutter="14" style="margin-top: 14px">
            <el-col :xs="24" :lg="12">
              <div class="glass-card topcard">
                <h4 class="sec-title">按主机</h4>
                <div v-for="h in dash.by_host || []" :key="h[0]" class="toprow">
                  <span class="topname">{{ h[0] }}</span>
                  <el-tag size="small" effect="plain">{{ h[1] }}</el-tag>
                </div>
                <div v-if="!(dash.by_host || []).length" class="muted">暂无检出</div>
              </div>
            </el-col>
            <el-col :xs="24" :lg="12">
              <div class="glass-card topcard">
                <h4 class="sec-title">按威胁类型</h4>
                <div v-for="t in dash.by_threat_type || []" :key="t[0]" class="toprow">
                  <span class="topname">{{ t[0] }}</span>
                  <el-tag size="small" effect="plain">{{ t[1] }}</el-tag>
                </div>
                <div v-if="!(dash.by_threat_type || []).length" class="muted">暂无检出</div>
              </div>
            </el-col>
          </el-row>
          <el-alert type="info" :closable="false" style="margin-top: 14px"
                    :title="`采集范围按白名单主机执行；最近采集：${dash.collect?.last_run || '尚未采集'}。`" />
        </template>
      </el-tab-pane>

      <el-tab-pane label="检出事件" name="detections">
        <div class="glass-card">
          <div class="query-row">
            <el-select v-model="fStatus" style="width: 130px" @change="page = 1; loadList()">
              <el-option value="" label="全部复核状态" />
              <el-option value="pending_review" label="待复核" />
              <el-option value="confirmed_malicious" label="确认恶意" />
              <el-option value="false_positive" label="误报" />
              <el-option value="restored" label="已恢复" />
              <el-option value="cleaned" label="已清理" />
            </el-select>
            <el-select v-model="fQstatus" style="width: 120px" @change="page = 1; loadList()">
              <el-option value="" label="全部留存状态" />
              <el-option v-for="(l, v) in QUAR_TYPE" :key="v" :value="v" :label="l" />
            </el-select>
            <el-input v-model="fQ" placeholder="文件/威胁名/主机" style="width: 180px" clearable
                      @keyup.enter="page = 1; loadList()" />
            <el-button @click="page = 1; loadList()">筛选</el-button>
            <el-button type="primary" plain @click="collectAll">触发采集</el-button>
          </div>
          <el-table :data="items" size="small" v-loading="loading"
                    @row-click="(r: any) => openDetail(r)">
            <el-table-column prop="detected_at" label="检出时间" width="140" />
            <el-table-column prop="host_name" label="主机" min-width="100" show-overflow-tooltip />
            <el-table-column prop="threat_name" label="威胁" min-width="140" show-overflow-tooltip />
            <el-table-column prop="file_name" label="文件" min-width="130" show-overflow-tooltip />
            <el-table-column prop="action_taken_display" label="Defender 处置" width="110" show-overflow-tooltip />
            <el-table-column label="留存" width="84" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="QUAR_TYPE[row.quarantine_status] || 'info'" disable-transitions>
                  {{ row.quarantine_status_display }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="复核" width="90" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="STATUS_TYPE[row.status] || 'info'" disable-transitions>
                  {{ row.status_display }}
                </el-tag>
              </template>
            </el-table-column>
          </el-table>
          <el-pagination layout="total, prev, pager, next" :total="total" :page-size="20"
                         :current-page="page"
                         @current-change="(p: number) => { page = p; loadList() }" class="pager" />
        </div>
      </el-tab-pane>

      <el-tab-pane label="操作审计" name="audit" />
      <el-tab-pane label="采集任务" name="tasks" />
    </el-tabs>

    <div v-if="tab === 'audit'" class="glass-card" style="margin-top: 14px">
      <div class="query-row">
        <h3 class="card-title" style="margin: 0">操作审计</h3>
        <el-input v-model="fauQ" placeholder="操作人/对象" style="width: 180px" clearable
                  @keyup.enter="auditPage = 1; loadAvAudit()" />
        <el-button @click="auditPage = 1; loadAvAudit()">筛选</el-button>
      </div>
      <el-table :data="auditRows" size="small">
        <el-table-column prop="created_at" label="时间" width="150" />
        <el-table-column prop="username" label="操作人" width="100" />
        <el-table-column prop="action" label="动作" width="110" />
        <el-table-column prop="object_repr" label="对象" min-width="200" show-overflow-tooltip />
        <el-table-column label="状态迁移" min-width="150">
          <template #default="{ row }">
            {{ row.old_status || '—' }} → {{ row.new_status || '—' }}
          </template>
        </el-table-column>
        <el-table-column prop="reason" label="原因" min-width="140" show-overflow-tooltip />
      </el-table>
      <el-pagination layout="total, prev, pager, next" :total="auditTotal" :page-size="20"
                     :current-page="auditPage"
                     @current-change="(p: number) => { auditPage = p; loadAvAudit() }" class="pager" />
    </div>

    <div v-if="tab === 'tasks'" class="glass-card" style="margin-top: 14px">
      <div class="query-row">
        <h3 class="card-title" style="margin: 0">采集任务（av_* playbook）</h3>
        <el-button size="small" @click="loadAvTasks">刷新</el-button>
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
                     @current-change="(p: number) => { taskPage = p; loadAvTasks() }" class="pager" />
    </div>

    <!-- 详情抽屉 -->
    <el-drawer v-model="detailOpen" title="检出详情" size="520px">
      <template v-if="detail">
        <el-descriptions :column="1" size="small" border>
          <el-descriptions-item label="主机">{{ detail.detection.host_name }}（{{ detail.detection.host_ip }}）</el-descriptions-item>
          <el-descriptions-item label="检出时间">{{ detail.detection.detected_at }}</el-descriptions-item>
          <el-descriptions-item label="威胁">{{ detail.detection.threat_name }}</el-descriptions-item>
          <el-descriptions-item label="Defender 处置">{{ detail.detection.action_taken_display }}</el-descriptions-item>
          <el-descriptions-item label="文件">{{ detail.detection.file_name }}</el-descriptions-item>
          <el-descriptions-item label="原始路径">
            <span class="mono">{{ detail.detection.original_path || '—' }}</span>
          </el-descriptions-item>
          <el-descriptions-item label="资源链">
            <span class="mono">{{ detail.detection.resource_path || '—' }}</span>
          </el-descriptions-item>
          <el-descriptions-item label="留存状态">{{ detail.detection.quarantine_status_display }}</el-descriptions-item>
          <el-descriptions-item v-if="detail.detection.quarantine_path" label="留存位置">
            <span class="mono">{{ detail.detection.quarantine_path }}</span>
          </el-descriptions-item>
          <el-descriptions-item v-if="detail.detection.sha256" label="SHA256">
            <span class="mono">{{ detail.detection.sha256 }}</span>
          </el-descriptions-item>
        </el-descriptions>

        <div v-if="user.isAdmin" class="actions">
          <el-button size="small" type="primary" plain
                     :disabled="!detail.detection.original_path"
                     @click="preserve(detail.detection)">留存副本</el-button>
          <el-button size="small" type="success" plain
                     @click="review(detail.detection, 'confirm')">确认恶意</el-button>
          <el-button size="small" type="info" plain
                     @click="review(detail.detection, 'false_positive')">标记误报</el-button>
          <el-button size="small" type="warning" plain
                     :disabled="detail.detection.quarantine_status !== 'preserved'"
                     @click="restore(detail.detection)">恢复文件</el-button>
          <el-button size="small" type="danger" plain
                     :disabled="detail.detection.quarantine_status !== 'preserved'"
                     @click="cleanup(detail.detection)">清理副本</el-button>
          <div class="muted act-hint">
            留存把隔离副本复制到 UNC 备份；恢复只写回副本、不调 Defender 放行；清理只删备份。
            复核是纯库标记；其余动作异步执行，稍后刷新查看。
          </div>
        </div>

        <h4 class="sec-title" style="margin-top: 18px">操作审计</h4>
        <el-timeline v-if="detail.logs.length" style="padding-left: 2px">
          <el-timeline-item v-for="(l, i) in detail.logs" :key="i" :timestamp="l.created_at">
            {{ l.username }} · {{ l.action }}
            <template v-if="l.old_status || l.new_status">（{{ l.old_status || '—' }} → {{ l.new_status || '—' }}）</template>
            <div v-if="l.reason" class="muted">{{ l.reason }}</div>
          </el-timeline-item>
        </el-timeline>
        <div v-else class="muted">暂无审计记录</div>
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.kpi-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 14px; }
.kpi { text-align: center; padding: 14px 8px; }
.kpi-num { font-size: 26px; font-weight: 700; line-height: 1.3; }
.topcard { min-height: 160px; }
.toprow { display: flex; justify-content: space-between; align-items: center; padding: 4px 0; font-size: 12.5px; }
.topname { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; margin-right: 8px; }
.sec-title { margin: 0 0 10px; font-size: 13.5px; }
.query-row { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
.pager { margin-top: 12px; justify-content: flex-end; }
.mono { font-family: Consolas, monospace; font-size: 12px; word-break: break-all; }
.actions { margin-top: 16px; display: flex; flex-wrap: wrap; gap: 8px; }
.act-hint { width: 100%; margin-top: 4px; line-height: 1.7; }
</style>
