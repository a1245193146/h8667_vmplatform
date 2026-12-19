<script setup lang="ts">
// 磁盘扩容（阶段二）：提交 / 历史 / 审批中心。
// 与旧页面同一套服务端口径：防篡改重查、快照拦截、<200GB+存储足自动审批、
// 队列不可用如实报错。详情抽屉对进行中任务 10s 轮询（与旧 detail 页一致）。
import { computed, onBeforeUnmount, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api } from '../api/client'
import { useUserStore } from '../stores/user'
import CaveatDrawer from '../components/CaveatDrawer.vue'

const user = useUserStore()
const tab = ref('submit')

// ---------------------------------------------------------------- 提交

const ip = ref('')
const querying = ref(false)
const vmInfo = ref<any>(null)
const disks = ref<any[]>([])
const selectedDisk = ref<any>(null)
const addSize = ref<number>(50)
const driveLetter = ref('')
const reason = ref('')
const submitting = ref(false)

const DRIVES = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('')

async function queryDisks() {
  if (!ip.value.trim()) {
    ElMessage.warning('请先输入虚拟机 IP')
    return
  }
  querying.value = true
  selectedDisk.value = null
  disks.value = []
  vmInfo.value = null
  try {
    const data = await api.get<any>(`/api/v1/resize/vm-disks/?ip=${encodeURIComponent(ip.value.trim())}`)
    disks.value = data.disks || []
    vmInfo.value = data.vm_status
    if (!disks.value.length) ElMessage.info('该虚拟机没有查询到磁盘')
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    querying.value = false
  }
}

const approvalHint = computed(() => {
  const d = selectedDisk.value
  if (!d) return ''
  const reserved = vmInfo.value?.safe_reserved_gb ?? 100
  const maxAuto = vmInfo.value?.auto_approve_max_gb ?? 200
  if (addSize.value >= maxAuto) {
    return `申请 ≥ ${maxAuto}GB：将转人工审批（管理员批准后执行）`
  }
  if ((d.free_space_gb ?? 0) < addSize.value + reserved) {
    return `存储余量不足（需为 ${d.datastore} 预留 ${reserved}GB）：将转人工审批`
  }
  return '符合自动审批条件，提交后立即开始执行'
})

async function submit() {
  if (!selectedDisk.value) {
    ElMessage.warning('请选择要扩容的磁盘')
    return
  }
  if (!reason.value.trim()) {
    ElMessage.warning('请填写扩容原因')
    return
  }
  submitting.value = true
  try {
    const row = await api.post<any>('/api/v1/resize/tasks/', {
      vm_ip: ip.value.trim(),
      disk_key: selectedDisk.value.disk_key,
      add_size: addSize.value,
      drive_letter: driveLetter.value || '',
      reason: reason.value.trim(),
    })
    if (row.approval_status === 'auto_approved') {
      ElMessage.success(`申请已自动批准，任务开始执行（任务 #${row.id}）`)
    } else {
      ElMessage.success(`申请已提交，等待管理员审批（任务 #${row.id}）`)
    }
    tab.value = 'history'
    openDetail(row.id)
    reason.value = ''
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    submitting.value = false
  }
}

// ---------------------------------------------------------------- 历史

const items = ref<any[]>([])
const total = ref(0)
const page = ref(1)
const fStatus = ref('')
const fIp = ref('')
const loadingList = ref(false)

const STATUS = [
  ['', '全部状态'],
  ['pending_approval', '待审批'],
  ['pending', '排队中'],
  ['running', '执行中'],
  ['success', '成功'],
  ['failed', '失败'],
  ['rejected', '已驳回'],
]
const STATUS_TYPE: Record<string, string> = {
  pending_approval: 'warning',
  approved: 'warning',
  pending: 'info',
  running: 'primary',
  success: 'success',
  failed: 'danger',
  rejected: 'danger',
}
const APPROVAL_TYPE: Record<string, string> = {
  pending: 'warning',
  auto_approved: 'success',
  approved: 'success',
  rejected: 'danger',
}

async function loadList() {
  loadingList.value = true
  try {
    const data = await api.get<any>(
      `/api/v1/resize/tasks/list/?page=${page.value}` +
        `&status=${fStatus.value}&ip=${encodeURIComponent(fIp.value)}`,
    )
    items.value = data.items
    total.value = data.total
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    loadingList.value = false
  }
}

// ---------------------------------------------------------------- 详情（轮询）

const detail = ref<any>(null)
const detailOpen = ref(false)
let pollTimer: number | undefined

function openDetail(id: number) {
  detailOpen.value = true
  loadDetail(id)
}

async function loadDetail(id: number) {
  try {
    detail.value = await api.get<any>(`/api/v1/resize/tasks/${id}/`)
  } catch (e: any) {
    ElMessage.error(e.message)
    detailOpen.value = false
    return
  }
  stopPoll()
  if (['pending', 'running', 'pending_approval'].includes(detail.value.status)) {
    pollTimer = window.setInterval(() => {
      if (detail.value && !['pending', 'running', 'pending_approval'].includes(detail.value.status)) {
        stopPoll()
        return
      }
      loadDetail(id)
    }, 10000)
  }
}

function stopPoll() {
  if (pollTimer) window.clearInterval(pollTimer)
  pollTimer = undefined
}

// ---------------------------------------------------------------- 审批

const pendingItems = ref<any[]>([])
const loadingPending = ref(false)

async function loadPending() {
  if (!user.isAdmin) return
  loadingPending.value = true
  try {
    const data = await api.get<any>('/api/v1/resize/approvals/')
    pendingItems.value = data.items
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    loadingPending.value = false
  }
}

async function approve(row: any) {
  try {
    await ElMessageBox.confirm(
      `批准 ${row.applicant} 对 ${row.vm_ip}（${row.disk_label}）扩容 ${row.add_size}GB？`,
      '审批确认',
      { type: 'warning', confirmButtonText: '批准并执行', cancelButtonText: '再想想' },
    )
  } catch {
    return
  }
  try {
    await api.post(`/api/v1/resize/approvals/${row.id}/approve/`)
    ElMessage.success('已批准，任务开始执行')
    loadPending()
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function reject(row: any) {
  let reasonText = ''
  try {
    const { value } = await ElMessageBox.prompt('请填写驳回原因（申请人可见）', '驳回申请', {
      inputValidator: (v: string) => (v && v.trim().length >= 2 ? true : '原因至少 2 个字'),
    })
    reasonText = value.trim()
  } catch {
    return
  }
  try {
    await api.post(`/api/v1/resize/approvals/${row.id}/reject/`, { reject_reason: reasonText })
    ElMessage.success('已驳回')
    loadPending()
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

function onTab(name: string) {
  if (name === 'history') loadList()
  if (name === 'approval') loadPending()
}

loadList()
onBeforeUnmount(stopPoll)
</script>

<template>
  <div class="resize">
    <el-tabs v-model="tab" @tab-change="onTab">
      <!-- 提交 -->
      <el-tab-pane label="提交申请" name="submit">
        <div class="glass-card">
          <div class="query-row">
            <el-input
              v-model="ip"
              placeholder="虚拟机 IP，如 192.168.2.100"
              style="max-width: 280px"
              clearable
              @keyup.enter="queryDisks"
            />
            <el-button type="primary" :loading="querying" @click="queryDisks">查询磁盘</el-button>
            <CaveatDrawer
              :sections="[
                {
                  title: '扩容规则',
                  items: [
                    '提交后后端会重新查询 vCenter 覆盖磁盘信息（页面传来的一切不作数）。',
                    '存在快照的虚拟机无法扩容，会在提交时拦截。',
                    `申请 < ${vmInfo?.auto_approve_max_gb ?? 200}GB 且存储余量充足（预留 ${vmInfo?.safe_reserved_gb ?? 100}GB）自动批准并立即执行；否则转管理员审批。`,
                    '扩虚拟磁盘成功后，开机状态的虚拟机会继续自动扩 Windows 分区；关机虚拟机请开机后手动扩分区。',
                  ],
                },
              ]"
            />
          </div>

          <el-alert
            v-if="vmInfo"
            :type="vmInfo.has_snapshot ? 'error' : 'info'"
            :closable="false"
            class="vm-alert"
          >
            <template #title>
              {{ vmInfo.vm_name || ip }}
              · 电源：{{ vmInfo.power_state === 'poweredOn' ? '已开机' : '已关机' }}
              <template v-if="vmInfo.has_snapshot">
                · 存在快照，无法在原磁盘扩容（请先删除快照）
              </template>
            </template>
          </el-alert>

          <el-table
            v-if="disks.length"
            :data="disks"
            size="small"
            highlight-current-row
            @current-change="(r: any) => (selectedDisk = r)"
          >
            <el-table-column width="60" align="center">
              <template #default="{ row }">
                <el-radio :model-value="selectedDisk?.disk_key" :label="row.disk_key" @click.prevent>
                  &nbsp;
                </el-radio>
              </template>
            </el-table-column>
            <el-table-column prop="disk_key" label="磁盘标识" min-width="120" />
            <el-table-column prop="label" label="磁盘" min-width="120" />
            <el-table-column label="当前容量" width="100" align="center">
              <template #default="{ row }">{{ row.size_gb }} GB</template>
            </el-table-column>
            <el-table-column prop="datastore" label="存储" min-width="120" />
            <el-table-column label="存储剩余" width="110" align="center">
              <template #default="{ row }">{{ row.free_space_gb }} GB</template>
            </el-table-column>
          </el-table>

          <el-form v-if="selectedDisk" label-width="90px" class="apply-form">
            <el-form-item label="扩容容量">
              <el-input-number v-model="addSize" :min="1" :max="500" :step="50" />
              <span class="muted" style="margin-left: 8px">GB</span>
            </el-form-item>
            <el-form-item label="盘符(选填)">
              <el-select v-model="driveLetter" clearable placeholder="自动" style="width: 100px">
                <el-option v-for="d in DRIVES" :key="d" :value="d" :label="d" />
              </el-select>
              <span class="muted" style="margin-left: 8px">仅开机虚拟机自动扩分区时使用</span>
            </el-form-item>
            <el-form-item label="扩容原因">
              <el-input
                v-model="reason"
                type="textarea"
                :rows="3"
                maxlength="500"
                show-word-limit
                placeholder="业务背景 / 空间告警截图描述等"
              />
            </el-form-item>
            <el-form-item>
              <el-alert v-if="approvalHint" :closable="false" type="info" class="hint">
                {{ approvalHint }}
              </el-alert>
            </el-form-item>
            <el-form-item>
              <el-button
                type="primary"
                :loading="submitting"
                :disabled="!!vmInfo?.has_snapshot"
                @click="submit"
              >
                提交申请
              </el-button>
            </el-form-item>
          </el-form>
        </div>
      </el-tab-pane>

      <!-- 历史 -->
      <el-tab-pane label="申请历史" name="history">
        <div class="glass-card">
          <div class="query-row">
            <el-select v-model="fStatus" style="width: 130px" @change="page = 1; loadList()">
              <el-option v-for="[v, l] in STATUS" :key="v" :value="v" :label="l" />
            </el-select>
            <el-input
              v-model="fIp"
              placeholder="按 IP 筛选"
              style="width: 180px"
              clearable
              @keyup.enter="page = 1; loadList()"
            />
            <el-button @click="page = 1; loadList()">筛选</el-button>
            <el-button @click="loadList" :loading="loadingList">刷新</el-button>
            <span class="muted">管理员可见全部申请；普通用户仅见本人</span>
          </div>
          <el-table :data="items" size="small" v-loading="loadingList">
            <el-table-column prop="id" label="#" width="64" />
            <el-table-column prop="applicant" label="申请人" width="90" />
            <el-table-column prop="vm_ip" label="虚拟机" width="130" />
            <el-table-column prop="disk_label" label="磁盘" min-width="110" />
            <el-table-column label="容量" width="110" align="center">
              <template #default="{ row }">{{ row.current_size }} → +{{ row.add_size }} GB</template>
            </el-table-column>
            <el-table-column label="审批" width="96" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="APPROVAL_TYPE[row.approval_status] || 'info'" disable-transitions>
                  {{ { pending: '待审批', auto_approved: '自动批', approved: '已批准', rejected: '已驳回' }[row.approval_status] || row.approval_status }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="状态" width="86" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="STATUS_TYPE[row.status] || 'info'" disable-transitions>
                  {{ row.status_display }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="create_time" label="申请时间" width="140" />
            <el-table-column label="操作" width="80" fixed="right">
              <template #default="{ row }">
                <el-button size="small" text type="primary" @click="openDetail(row.id)">详情</el-button>
              </template>
            </el-table-column>
          </el-table>
          <el-pagination
            layout="total, prev, pager, next"
            :total="total"
            :page-size="20"
            :current-page="page"
            @current-change="(p: number) => { page = p; loadList() }"
            class="pager"
          />
        </div>
      </el-tab-pane>

      <!-- 审批 -->
      <el-tab-pane v-if="user.isAdmin" label="审批中心" name="approval">
        <div class="glass-card">
          <div class="query-row">
            <span style="font-weight: 600">待审批申请</span>
            <el-button size="small" @click="loadPending" :loading="loadingPending">刷新</el-button>
          </div>
          <el-table :data="pendingItems" size="small" v-loading="loadingPending">
            <el-table-column prop="id" label="#" width="64" />
            <el-table-column prop="applicant" label="申请人" width="90" />
            <el-table-column prop="vm_ip" label="虚拟机" width="130" />
            <el-table-column prop="disk_label" label="磁盘" min-width="110" />
            <el-table-column prop="disk_key" label="磁盘标识" width="110" />
            <el-table-column label="容量" width="110" align="center">
              <template #default="{ row }">{{ row.current_size }} → +{{ row.add_size }} GB</template>
            </el-table-column>
            <el-table-column label="存储剩余" width="100" align="center">
              <template #default="{ row }">{{ row.datastore_free_gb }} GB</template>
            </el-table-column>
            <el-table-column prop="reason" label="原因" min-width="160" show-overflow-tooltip />
            <el-table-column prop="create_time" label="申请时间" width="140" />
            <el-table-column label="操作" width="140" fixed="right">
              <template #default="{ row }">
                <el-button size="small" type="success" @click="approve(row)">批准</el-button>
                <el-button size="small" type="danger" @click="reject(row)">驳回</el-button>
              </template>
            </el-table-column>
          </el-table>
          <el-empty v-if="!loadingPending && !pendingItems.length" description="暂无待审批申请" :image-size="72" />
        </div>
      </el-tab-pane>
    </el-tabs>

    <!-- 详情抽屉 -->
    <el-drawer v-model="detailOpen" title="任务详情" size="480px" @closed="stopPoll">
      <template v-if="detail">
        <el-descriptions :column="2" size="small" border>
          <el-descriptions-item label="任务号">{{ detail.id }}</el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag size="small" :type="STATUS_TYPE[detail.status] || 'info'">{{ detail.status_display }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="申请人">{{ detail.applicant }}</el-descriptions-item>
          <el-descriptions-item label="虚拟机">{{ detail.vm_ip }}</el-descriptions-item>
          <el-descriptions-item label="磁盘">{{ detail.disk_label }}</el-descriptions-item>
          <el-descriptions-item label="磁盘标识">{{ detail.disk_key }}</el-descriptions-item>
          <el-descriptions-item label="当前容量">{{ detail.current_size }} GB</el-descriptions-item>
          <el-descriptions-item label="扩容">
            +{{ detail.add_size }} GB{{ detail.drive_letter ? `（盘符 ${detail.drive_letter}）` : '' }}
          </el-descriptions-item>
          <el-descriptions-item label="存储">{{ detail.datastore_name }}</el-descriptions-item>
          <el-descriptions-item label="申请时剩余">{{ detail.datastore_free_gb }} GB</el-descriptions-item>
          <el-descriptions-item label="申请时间">{{ detail.create_time }}</el-descriptions-item>
          <el-descriptions-item label="完成时间">{{ detail.finish_time || '—' }}</el-descriptions-item>
          <el-descriptions-item label="审批" :span="2">
            {{ { pending: '待审批', auto_approved: '自动批准', approved: `已批准（${detail.approved_by}）`, rejected: `已驳回（${detail.approved_by}）` }[detail.approval_status] || detail.approval_status }}
            <template v-if="detail.approval_status === 'rejected' && detail.reject_reason">
              ：{{ detail.reject_reason }}
            </template>
          </el-descriptions-item>
        </el-descriptions>
        <div class="detail-sec">
          <h4>扩容原因</h4>
          <p class="detail-text">{{ detail.reason }}</p>
        </div>
        <div v-if="detail.result" class="detail-sec">
          <h4>执行结果</h4>
          <p class="detail-text">{{ detail.result }}</p>
        </div>
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.query-row { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
.vm-alert { margin-bottom: 12px; }
.apply-form { margin-top: 18px; max-width: 560px; }
.hint :deep(.el-alert__content) { font-size: 12.5px; }
.pager { margin-top: 12px; justify-content: flex-end; }
.detail-sec { margin-top: 16px; }
.detail-sec h4 { margin: 0 0 6px; font-size: 13.5px; }
.detail-text { white-space: pre-wrap; word-break: break-word; font-size: 13px; color: #5e6a7c; margin: 0; }
</style>
