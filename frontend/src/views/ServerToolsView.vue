<script setup lang="ts">
// 服务器工具（收尾阶段补齐）：授权登录。
// "提交即自动执行"（与旧页一致）——写 AD userWorkstations + 本地管理员组。
// 受信任站点功能已随 2026-12 的下线移除，本页只剩这一项，不再用标签页。
import { onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api/client'
import CaveatDrawer from '../components/CaveatDrawer.vue'

const authForm = ref({ login_account: '', hostname_ip: '', reason: '' })
const authSubmitting = ref(false)
const authItems = ref<any[]>([])
const authTotal = ref(0)
const authPage = ref(1)

async function submitAuth() {
  authSubmitting.value = true
  try {
    const row = await api.post<any>('/api/v1/resize/serverauth/', authForm.value)
    ElMessage.success(`授权任务已提交并开始执行（任务 #${row.id}）`)
    authForm.value = { login_account: '', hostname_ip: '', reason: '' }
    loadAuth()
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    authSubmitting.value = false
  }
}

async function loadAuth() {
  try {
    const d = await api.get<any>(`/api/v1/resize/serverauth/list/?page=${authPage.value}`)
    authItems.value = d.items
    authTotal.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

const STATUS_TYPE: Record<string, string> = {
  pending: 'info', running: 'primary', success: 'success', failed: 'danger',
}

onMounted(loadAuth)
</script>

<template>
  <div class="tools">
    <div class="glass-card">
      <el-form label-width="110px" style="max-width: 560px">
        <el-form-item label="域账号">
          <el-input v-model="authForm.login_account" placeholder="例如 zhangsan（sAMAccountName）" />
        </el-form-item>
        <el-form-item label="服务器">
          <el-input v-model="authForm.hostname_ip" placeholder="IP/主机名，多台用英文逗号分隔" />
        </el-form-item>
        <el-form-item label="授权原因">
          <el-input v-model="authForm.reason" type="textarea" :rows="3" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="authSubmitting" @click="submitAuth">提交（立即执行）</el-button>
          <CaveatDrawer :sections="[{
            title: '执行内容',
            items: [
              '写入 AD 账号的 userWorkstations（限制可登录的主机），并把域账号加入各目标机的本地 Administrators 组。',
              '提交即自动执行（无需审批）；逐台结果写入执行记录。',
            ],
          }, {
            title: '已下线的功能',
            items: [
              '「受信任站点」设置已于 2026-12 下线：通过组策略把域名加入用户 IE/Edge 受信任站点的入口与接口均已删除。',
            ],
          }]" />
        </el-form-item>
      </el-form>
    </div>
    <div class="glass-card" style="margin-top: 14px">
      <div class="query-row">
        <h3 class="card-title" style="margin: 0">授权记录</h3>
        <el-button size="small" @click="loadAuth">刷新</el-button>
      </div>
      <el-table :data="authItems" size="small">
        <el-table-column prop="id" label="#" width="64" />
        <el-table-column prop="applicant" label="申请人" width="90" />
        <el-table-column prop="login_account" label="域账号" width="110" />
        <el-table-column prop="target" label="服务器" min-width="180" show-overflow-tooltip />
        <el-table-column label="状态" width="86" align="center">
          <template #default="{ row }">
            <el-tag size="small" :type="STATUS_TYPE[row.status] || 'info'" disable-transitions>
              {{ row.status_display }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="result" label="结果" min-width="200" show-overflow-tooltip />
        <el-table-column prop="create_time" label="时间" width="140" />
      </el-table>
      <el-pagination layout="total, prev, pager, next" :total="authTotal" :page-size="20"
                     :current-page="authPage"
                     @current-change="(p: number) => { authPage = p; loadAuth() }" class="pager" />
    </div>
  </div>
</template>

<style scoped>
.query-row { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
.pager { margin-top: 12px; justify-content: flex-end; }
</style>
