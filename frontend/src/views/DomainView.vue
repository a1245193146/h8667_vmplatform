<script setup lang="ts">
// 域名配置（收尾阶段补齐）：申请 .4307.com 域名解析 + nginx 反代/负载均衡/SSL。
// 一律人工审批（与旧页一致）：nginx/DNS/SSL 任一步失败都不该无人复核。
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api } from '../api/client'
import { useUserStore } from '../stores/user'
import CaveatDrawer from '../components/CaveatDrawer.vue'

const user = useUserStore()
const tab = ref('submit')

const form = ref({ domain: '', backend_ip: '', port: 80, reason: '' })
const submitting = ref(false)

async function submit() {
  submitting.value = true
  try {
    const row = await api.post<any>('/api/v1/resize/domain/', form.value)
    ElMessage.success(`申请已提交，等待管理员审批（任务 #${row.id}）`)
    form.value = { domain: '', backend_ip: '', port: 80, reason: '' }
    tab.value = 'history'
    openDetail(row.id)
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    submitting.value = false
  }
}

const items = ref<any[]>([])
const total = ref(0)
const page = ref(1)
const loading = ref(false)

const APPROVAL_TYPE: Record<string, string> = {
  pending: 'warning', approved: 'success', rejected: 'danger',
}
const STATUS_TYPE: Record<string, string> = {
  pending_approval: 'warning', pending: 'info', running: 'primary',
  success: 'success', failed: 'danger', rejected: 'danger',
}

async function loadList() {
  loading.value = true
  try {
    const d = await api.get<any>(`/api/v1/resize/domain/list/?page=${page.value}`)
    items.value = d.items
    total.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    loading.value = false
  }
}

const detail = ref<any>(null)
const detailOpen = ref(false)
let pollTimer: number | undefined

async function openDetail(id: number) {
  detailOpen.value = true
  await loadDetail(id)
}

async function loadDetail(id: number) {
  try {
    detail.value = await api.get<any>(`/api/v1/resize/domain/${id}/`)
  } catch (e: any) {
    ElMessage.error(e.message)
    detailOpen.value = false
    return
  }
  stopPoll()
  if (['pending_approval', 'pending', 'running'].includes(detail.value.status)) {
    pollTimer = window.setInterval(() => {
      if (detail.value && !['pending_approval', 'pending', 'running'].includes(detail.value.status)) {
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

// 审批
const pendingItems = ref<any[]>([])

async function loadPending() {
  if (!user.isAdmin) return
  try {
    const d = await api.get<any>('/api/v1/resize/domain/approvals/')
    pendingItems.value = d.items
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function approve(row: any) {
  try {
    await ElMessageBox.confirm(
      `批准 ${row.applicant} 的域名 ${row.domain} → ${row.backend_ip}:${row.port}？批准后自动配置 DNS 解析、nginx 反代与负载均衡、SSL 证书。`,
      '审批确认', { type: 'warning', confirmButtonText: '批准并执行' },
    )
  } catch {
    return
  }
  try {
    await api.post(`/api/v1/resize/domain/${row.id}/approve/`)
    ElMessage.success('已批准，配置任务开始执行')
    loadPending()
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function reject(row: any) {
  let reason = ''
  try {
    const { value } = await ElMessageBox.prompt('请填写驳回原因（申请人可见）', '驳回申请', {
      inputValidator: (v: string) => (v && v.trim().length >= 2 ? true : '原因至少 2 个字'),
    })
    reason = value.trim()
  } catch {
    return
  }
  try {
    await api.post(`/api/v1/resize/domain/${row.id}/reject/`, { reject_reason: reason })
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

onMounted(loadList)
onBeforeUnmount(stopPoll)
</script>

<template>
  <div class="dom">
    <el-tabs v-model="tab" @tab-change="onTab">
      <el-tab-pane label="提交申请" name="submit">
        <div class="glass-card">
          <el-form label-width="110px" style="max-width: 560px">
            <el-form-item label="域名">
              <el-input v-model="form.domain" placeholder="例如 myapp.4307.com（必须以 .4307.com 结尾）" />
            </el-form-item>
            <el-form-item label="后端服务 IP">
              <el-input v-model="form.backend_ip" placeholder="例如 192.168.1.100" style="width: 220px" />
            </el-form-item>
            <el-form-item label="后端端口">
              <el-input-number v-model="form.port" :min="1" :max="65535" />
            </el-form-item>
            <el-form-item label="申请原因">
              <el-input v-model="form.reason" type="textarea" :rows="3" maxlength="500" show-word-limit />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :loading="submitting" @click="submit">提交申请</el-button>
              <CaveatDrawer :sections="[{
                title: '执行内容',
                items: [
                  '管理员批准后自动完成：DNS 解析（A 记录指向前端机）→ nginx 443/80 反向代理 → upstream 负载均衡 → ADCS 签发 SSL 证书并部署。',
                  '四步各自成败会分别写进执行结果；部分失败也会如实标注，不会谎报全部成功。',
                  '域名唯一：同一域名重复申请会被拒绝。',
                ],
              }]" />
            </el-form-item>
          </el-form>
        </div>
      </el-tab-pane>

      <el-tab-pane label="申请历史" name="history">
        <div class="glass-card">
          <div class="query-row">
            <el-button size="small" @click="loadList" :loading="loading">刷新</el-button>
            <span class="muted">管理员可见全部；普通用户仅见本人</span>
          </div>
          <el-table :data="items" size="small" v-loading="loading">
            <el-table-column prop="id" label="#" width="64" />
            <el-table-column prop="applicant" label="申请人" width="90" />
            <el-table-column prop="domain" label="域名" min-width="150" />
            <el-table-column label="后端" min-width="150">
              <template #default="{ row }">{{ row.backend_ip }}:{{ row.port }}</template>
            </el-table-column>
            <el-table-column label="审批" width="86" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="APPROVAL_TYPE[row.approval_status] || 'info'" disable-transitions>
                  {{ { pending: '待审批', approved: '已批准', rejected: '已驳回' }[row.approval_status] || row.approval_status }}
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
          <el-pagination layout="total, prev, pager, next" :total="total" :page-size="20"
                         :current-page="page"
                         @current-change="(p: number) => { page = p; loadList() }" class="pager" />
        </div>
      </el-tab-pane>

      <el-tab-pane v-if="user.isAdmin" label="审批中心" name="approval">
        <div class="glass-card">
          <div class="query-row">
            <span style="font-weight: 600">待审批域名申请</span>
            <el-button size="small" @click="loadPending">刷新</el-button>
          </div>
          <el-table :data="pendingItems" size="small">
            <el-table-column prop="id" label="#" width="64" />
            <el-table-column prop="applicant" label="申请人" width="90" />
            <el-table-column prop="domain" label="域名" min-width="150" />
            <el-table-column label="后端" min-width="140">
              <template #default="{ row }">{{ row.backend_ip }}:{{ row.port }}</template>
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
          <el-empty v-if="!pendingItems.length" description="暂无待审批申请" :image-size="72" />
        </div>
      </el-tab-pane>
    </el-tabs>

    <el-drawer v-model="detailOpen" title="域名任务详情" size="480px" @closed="stopPoll">
      <template v-if="detail">
        <el-descriptions :column="1" size="small" border>
          <el-descriptions-item label="任务号">{{ detail.id }}</el-descriptions-item>
          <el-descriptions-item label="域名">{{ detail.domain }}</el-descriptions-item>
          <el-descriptions-item label="后端">{{ detail.backend_ip }}:{{ detail.port }}</el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag size="small" :type="STATUS_TYPE[detail.status] || 'info'">{{ detail.status_display }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="审批">
            {{ { pending: '待审批', approved: `已批准（${detail.approved_by}）`, rejected: `已驳回（${detail.approved_by}）` }[detail.approval_status] || '' }}
            <template v-if="detail.approval_status === 'rejected' && detail.reject_reason">：{{ detail.reject_reason }}</template>
          </el-descriptions-item>
          <el-descriptions-item label="申请时间">{{ detail.create_time }}</el-descriptions-item>
          <el-descriptions-item label="完成时间">{{ detail.finish_time || '—' }}</el-descriptions-item>
        </el-descriptions>
        <div v-if="detail.result" class="detail-sec">
          <h4>执行结果</h4>
          <pre class="result-pre">{{ detail.result }}</pre>
        </div>
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.query-row { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
.pager { margin-top: 12px; justify-content: flex-end; }
.detail-sec { margin-top: 16px; }
.detail-sec h4 { margin: 0 0 6px; font-size: 13.5px; }
.result-pre {
  margin: 0; padding: 10px 12px; background: #f7f8fa; border-radius: 6px;
  font-size: 12.5px; line-height: 1.7; white-space: pre-wrap; word-break: break-word;
}
</style>
