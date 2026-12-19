<script setup lang="ts">
// 服务器工具（收尾阶段补齐）：授权登录 + 受信任站点。
// 两者都是"提交即自动执行"（与旧页一致）——写 AD userWorkstations / GPO 组策略。
import { onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api/client'
import CaveatDrawer from '../components/CaveatDrawer.vue'

const tab = ref('auth')

// ---------------------------------------------------------------- 授权登录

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

// ---------------------------------------------------------------- 受信任站点

const siteForm = ref({ domain: '', reason: '' })
const siteSubmitting = ref(false)
const siteItems = ref<any[]>([])
const siteTotal = ref(0)
const sitePage = ref(1)

async function submitSite() {
  siteSubmitting.value = true
  try {
    const row = await api.post<any>('/api/v1/resize/trustsite/', siteForm.value)
    ElMessage.success(`设置任务已提交并开始执行（任务 #${row.id}）`)
    siteForm.value = { domain: '', reason: '' }
    loadSite()
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    siteSubmitting.value = false
  }
}

async function loadSite() {
  try {
    const d = await api.get<any>(`/api/v1/resize/trustsite/list/?page=${sitePage.value}`)
    siteItems.value = d.items
    siteTotal.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

const STATUS_TYPE: Record<string, string> = {
  pending: 'info', running: 'primary', success: 'success', failed: 'danger',
}

function onTab(name: string) {
  if (name === 'auth') loadAuth()
  if (name === 'site') loadSite()
}

onMounted(loadAuth)
</script>

<template>
  <div class="tools">
    <el-tabs v-model="tab" @tab-change="onTab">
      <!-- 授权登录 -->
      <el-tab-pane label="授权登录" name="auth">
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
      </el-tab-pane>

      <!-- 受信任站点 -->
      <el-tab-pane label="受信任站点" name="site">
        <div class="glass-card">
          <el-form label-width="110px" style="max-width: 560px">
            <el-form-item label="域名">
              <el-input v-model="siteForm.domain" placeholder="例如 myapp.4307.com" />
            </el-form-item>
            <el-form-item label="原因">
              <el-input v-model="siteForm.reason" type="textarea" :rows="3" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :loading="siteSubmitting" @click="submitSite">提交（立即执行）</el-button>
              <CaveatDrawer :sections="[{
                title: '执行内容',
                items: [
                  '通过组策略把域名加入用户的 IE/Edge 受信任站点（HKCU ZoneMap）。',
                  '提交即自动执行；组策略下发需要一点时间在客户端生效。',
                ],
              }]" />
            </el-form-item>
          </el-form>
        </div>
        <div class="glass-card" style="margin-top: 14px">
          <div class="query-row">
            <h3 class="card-title" style="margin: 0">设置记录</h3>
            <el-button size="small" @click="loadSite">刷新</el-button>
          </div>
          <el-table :data="siteItems" size="small">
            <el-table-column prop="id" label="#" width="64" />
            <el-table-column prop="applicant" label="申请人" width="90" />
            <el-table-column prop="domain" label="域名" min-width="170" />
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
          <el-pagination layout="total, prev, pager, next" :total="siteTotal" :page-size="20"
                         :current-page="sitePage"
                         @current-change="(p: number) => { sitePage = p; loadSite() }" class="pager" />
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<style scoped>
.query-row { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
.pager { margin-top: 12px; justify-content: flex-end; }
</style>
