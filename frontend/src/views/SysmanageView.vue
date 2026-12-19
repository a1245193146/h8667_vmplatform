<script setup lang="ts">
// 系统管理（阶段三）：配置 / 执行留痕 / 配置审计 / 主机清单。
// 凭据只写不读（输入框永远留空，提交空串=不改）；保存/恢复/清理、主机同步与启停仅管理员。
import { onMounted, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api } from '../api/client'
import CaveatDrawer from '../components/CaveatDrawer.vue'
import { useUserStore } from '../stores/user'

const user = useUserStore()
const tab = ref('config')

// ---------------------------------------------------------------- 配置

const groups = ref<Array<[string, string, any[]]>>([])
const configMeta = ref({ overridden: 0, total_editable: 0, db_ok: true, db_error: '' })
const editValues = ref<Record<string, string>>({})
const savingKey = ref('')

async function loadConfig() {
  try {
    const d = await api.get<any>('/api/v1/sysmanage/config/')
    groups.value = d.groups || []
    configMeta.value = { overridden: d.overridden, total_editable: d.total_editable,
                         db_ok: d.db_ok, db_error: d.db_error }
    editValues.value = {}
    for (const [, , items] of groups.value) {
      for (const it of items) editValues.value[it.key] = it.form_value ?? ''
    }
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function saveItem(it: any) {
  const value = editValues.value[it.key] ?? ''
  savingKey.value = it.key
  try {
    const d = await api.post<any>('/api/v1/sysmanage/config/save/', { key: it.key, value })
    ElMessage.success(d.message)
    loadConfig()
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    savingKey.value = ''
  }
}

async function resetItem(it: any) {
  try {
    await ElMessageBox.confirm(
      `恢复「${it.desc || it.key}」为出厂默认（${it.default_display}）？`,
      '恢复默认', { type: 'warning' },
    )
  } catch {
    return
  }
  try {
    const d = await api.post<any>('/api/v1/sysmanage/config/reset/', { key: it.key })
    ElMessage.success(d.message)
    loadConfig()
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

// ---------------------------------------------------------------- 执行留痕

const logs = ref<any[]>([])
const logsTotal = ref(0)
const logsPage = ref(1)
const modules = ref<string[]>([])
const fModule = ref('')
const fStatus = ref('')
const fQ = ref('')
const logsLoading = ref(false)

async function loadLogs() {
  logsLoading.value = true
  try {
    const d = await api.get<any>(
      `/api/v1/sysmanage/execlogs/?page=${logsPage.value}` +
        `&module=${fModule.value}&status=${fStatus.value}&q=${encodeURIComponent(fQ.value)}`,
    )
    logs.value = d.items
    logsTotal.value = d.total
    modules.value = d.modules || []
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    logsLoading.value = false
  }
}

const LOG_STATUS_TYPE: Record<string, string> = {
  success: 'success', failed: 'danger', timeout: 'warning', error: 'danger',
}
// 执行留痕的"来源模块"在库里是自由文本，这里只做展示用的中文映射。
// firewall 是防火墙模块下线（2026-12）前的历史留痕：原值保留，仍可按它筛选。
const MODULE_LABELS: Record<string, string> = {
  host: '主机清单', antivirus: '病毒检测', opsanalysis: '运维分析',
  linkboard: '链路看板', serverops: '服务器运维', sysmanage: '系统管理',
  reports: '报表', resize: '磁盘扩容', firewall: '防火墙（已下线）',
}

const detailOpen = ref(false)
const logDetail = ref<any>(null)

async function openLog(row: any) {
  detailOpen.value = true
  try {
    logDetail.value = await api.get<any>(`/api/v1/sysmanage/execlogs/${row.id}/`)
  } catch (e: any) {
    ElMessage.error(e.message)
    detailOpen.value = false
  }
}

async function purgeLogs() {
  try {
    await ElMessageBox.confirm(
      '按保留期清理执行留痕（探活类约保留 7 天，其余约 90 天）？清理动作本身会写入留痕。',
      '清理留痕', { type: 'warning' },
    )
  } catch {
    return
  }
  try {
    const d = await api.post<any>('/api/v1/sysmanage/execlogs/purge/')
    ElMessage.success(d.message)
    loadLogs()
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

// ---------------------------------------------------------------- 主机清单
// 数据是原防火墙模块的主机资产表：杀毒、运维分析、链路看板、服务器运维共用的主机清单。
// 防火墙模块 2026-12 下线后，查看 / 同步 / 启停的入口挪到这里。

const hosts = ref<any[]>([])
const hostsTotal = ref(0)
const hostsPage = ref(1)
const hostQuery = ref('')
const hostEnabled = ref('')
const hostGroup = ref('')
const hostMeta = ref<any>({ total_hosts: 0, enabled_hosts: 0, online_hosts: 0, groups: [], last_sync: null })
const hostsLoading = ref(false)
const syncing = ref(false)
const togglingId = ref(0)

const HOST_CAVEATS = [
  {
    title: '主机清单从哪来',
    items: [
      '清单来自 Ansible inventory 的 [windows] 组：每日 02:00 自动同步一次，也可在这里手动同步（仅管理员），执行结果见"执行留痕"。',
      'inventory 里消失的主机不会被自动删除，需要在这里手动停用。',
    ],
  },
  {
    title: '各列的含义',
    items: [
      '在线：来自链路看板的探活（Windows 探 WinRM 5985，其余探 SSH 22），每轮探活后更新；某一轮无法判定时保持上一次的结论。',
      '停用：这台主机退出病毒采集、链路探活和服务器运维的主机选项，但不会从清单里删除。只有管理员能操作，并记入"配置审计"。',
    ],
  },
]

async function loadHosts() {
  hostsLoading.value = true
  try {
    const d = await api.get<any>(
      `/api/v1/hosts/?page=${hostsPage.value}` +
        `&q=${encodeURIComponent(hostQuery.value)}&enabled=${hostEnabled.value}` +
        `&group=${encodeURIComponent(hostGroup.value)}`)
    hosts.value = d.items
    hostsTotal.value = d.total
    hostMeta.value = d
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    hostsLoading.value = false
  }
}

async function syncHosts() {
  syncing.value = true
  try {
    const d = await api.post<any>('/api/v1/hosts/sync/')
    ElMessage.success(d.message || '同步任务已提交')
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    syncing.value = false
  }
}

async function toggleHost(row: any) {
  const next = !row.enabled
  const verb = next ? '启用' : '停用'
  try {
    await ElMessageBox.confirm(
      `${verb} ${row.hostname || row.ip}（${row.ip}）？`
        + (next ? '' : '停用后它会退出病毒采集与链路探活。'),
      `${verb}主机`, { type: 'warning' },
    )
  } catch {
    return
  }
  togglingId.value = row.id
  try {
    const d = await api.post<any>(`/api/v1/hosts/${row.id}/enabled/`, { enabled: next })
    ElMessage.success(d.message || `已${verb}`)
    loadHosts()
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    togglingId.value = 0
  }
}

// ---------------------------------------------------------------- 配置审计

const audits = ref<any[]>([])
const auditsTotal = ref(0)
const auditsPage = ref(1)
const faKey = ref('')
const faUser = ref('')

async function loadAudits() {
  try {
    const d = await api.get<any>(
      `/api/v1/sysmanage/config/audit/?page=${auditsPage.value}` +
        `&key=${encodeURIComponent(faKey.value)}&username=${encodeURIComponent(faUser.value)}`,
    )
    audits.value = d.items
    auditsTotal.value = d.total
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

function onTab(name: string) {
  if (name === 'config') loadConfig()
  if (name === 'hosts') loadHosts()
  if (name === 'execlogs') loadLogs()
  if (name === 'audit') loadAudits()
}

onMounted(() => {
  loadConfig()
  loadLogs()
})
</script>

<template>
  <div class="sys">
    <el-tabs v-model="tab" @tab-change="onTab">
      <!-- 配置 -->
      <el-tab-pane label="平台配置" name="config">
        <el-alert v-if="!configMeta.db_ok" type="error" :closable="false"
                  :title="`配置表不可用：${configMeta.db_error}（先完成 migrate）`" class="gap-b" />
        <div class="query-row">
          <span class="muted">
            白名单内 {{ configMeta.total_editable }} 项可改，已覆盖 {{ configMeta.overridden }} 项；
            保存即生效（web 进程），worker 侧每 10 分钟自动收敛；凭据类只写不读。
          </span>
        </div>
        <el-collapse v-for="(g, gi) in groups" :key="gi" class="cfg-group">
          <el-collapse-item :title="`${g[0]}（${g[2].length} 项）`" :name="g[1]">
            <el-table :data="g[2]" size="small">
              <el-table-column prop="desc" label="配置项" min-width="220" show-overflow-tooltip>
                <template #default="{ row }">
                  {{ row.desc }}
                  <el-tag v-if="row.is_secret" size="small" type="warning" effect="plain" style="margin-left: 4px">
                    凭据
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="key" label="键" min-width="180" show-overflow-tooltip>
                <template #default="{ row }">
                  <span class="mono">{{ row.key }}</span>
                </template>
              </el-table-column>
              <el-table-column label="当前生效" min-width="150">
                <template #default="{ row }">
                  <el-tag v-if="row.has_override" size="small" type="warning" effect="plain">已覆盖</el-tag>
                  <span style="margin-left: 6px">{{ row.display || '（空）' }}</span>
                </template>
              </el-table-column>
              <el-table-column v-if="user.isAdmin" label="修改" min-width="240">
                <template #default="{ row }">
                  <div class="edit-cell">
                    <el-input
                      v-model="editValues[row.key]"
                      size="small"
                      :type="row.value_type === 'bool' ? 'text' : 'text'"
                      :placeholder="row.is_secret ? '输入新值（留空=不改）' : row.default_display"
                      style="width: 170px"
                    />
                    <el-button size="small" type="primary" plain :loading="savingKey === row.key"
                               @click="saveItem(row)">保存</el-button>
                    <el-button v-if="row.has_override" size="small" @click="resetItem(row)">恢复默认</el-button>
                  </div>
                </template>
              </el-table-column>
            </el-table>
          </el-collapse-item>
        </el-collapse>
      </el-tab-pane>

      <!-- 主机清单 -->
      <el-tab-pane label="主机清单" name="hosts">
        <div class="glass-card">
          <div class="query-row">
            <el-input v-model="hostQuery" placeholder="IP / 主机名 / 系统" style="width: 200px" clearable
                      @keyup.enter="hostsPage = 1; loadHosts()" />
            <el-select v-model="hostEnabled" style="width: 120px" clearable placeholder="纳管状态"
                       @change="hostsPage = 1; loadHosts()">
              <el-option value="true" label="已启用" />
              <el-option value="false" label="已停用" />
            </el-select>
            <el-select v-model="hostGroup" style="width: 160px" clearable placeholder="Ansible 分组"
                       @change="hostsPage = 1; loadHosts()">
              <el-option v-for="g in hostMeta.groups || []" :key="g" :value="g" :label="g" />
            </el-select>
            <el-button @click="hostsPage = 1; loadHosts()">筛选</el-button>
            <el-button v-if="user.isAdmin" type="primary" plain :loading="syncing" @click="syncHosts">
              同步 inventory
            </el-button>
            <CaveatDrawer :sections="HOST_CAVEATS" />
          </div>
          <div class="query-row muted summary-line">
            共 {{ hostMeta.total_hosts }} 台，启用 {{ hostMeta.enabled_hosts }} 台，在线 {{ hostMeta.online_hosts }} 台；
            <template v-if="hostMeta.last_sync">
              上次同步 {{ hostMeta.last_sync.at }} · {{ hostMeta.last_sync.status_display }}
            </template>
            <template v-else>尚未同步过</template>
          </div>
          <el-table :data="hosts" size="small" v-loading="hostsLoading">
            <el-table-column prop="ip" label="IP" width="150" />
            <el-table-column prop="hostname" label="主机名" min-width="150" show-overflow-tooltip />
            <el-table-column prop="os_version" label="系统" min-width="140" show-overflow-tooltip />
            <el-table-column prop="department" label="部门" width="110" show-overflow-tooltip />
            <el-table-column prop="ansible_group" label="分组" width="100" />
            <el-table-column label="在线" width="86" align="center">
              <template #default="{ row }">
                <el-tag size="small" effect="plain" disable-transitions
                        :type="!row.enabled ? 'info' : row.is_online ? 'success' : 'danger'">
                  {{ !row.enabled ? '不探测' : row.is_online ? '在线' : '离线' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="纳管" width="86" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.enabled ? 'success' : 'info'" disable-transitions>
                  {{ row.enabled ? '启用' : '停用' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column v-if="user.isAdmin" label="操作" width="96" align="center">
              <template #default="{ row }">
                <el-button size="small" :type="row.enabled ? 'warning' : 'success'" plain
                           :loading="togglingId === row.id" @click="toggleHost(row)">
                  {{ row.enabled ? '停用' : '启用' }}
                </el-button>
              </template>
            </el-table-column>
          </el-table>
          <el-pagination layout="total, prev, pager, next" :total="hostsTotal" :page-size="20"
                         :current-page="hostsPage"
                         @current-change="(p: number) => { hostsPage = p; loadHosts() }" class="pager" />
        </div>
      </el-tab-pane>

      <!-- 执行留痕 -->
      <el-tab-pane label="执行留痕" name="execlogs">
        <div class="glass-card">
          <div class="query-row">
            <el-select v-model="fModule" style="width: 140px" clearable placeholder="模块"
                       @change="logsPage = 1; loadLogs()">
              <el-option v-for="m in modules" :key="m" :value="m" :label="MODULE_LABELS[m] || m" />
            </el-select>
            <el-select v-model="fStatus" style="width: 120px" clearable placeholder="结果"
                       @change="logsPage = 1; loadLogs()">
              <el-option value="not_success" label="非成功" />
              <el-option v-for="(l, v) in LOG_STATUS_TYPE" :key="v" :value="v" :label="l" />
            </el-select>
            <el-input v-model="fQ" placeholder="命令关键字" style="width: 180px" clearable
                      @keyup.enter="logsPage = 1; loadLogs()" />
            <el-button @click="logsPage = 1; loadLogs()">筛选</el-button>
            <el-button v-if="user.isAdmin" type="warning" plain @click="purgeLogs">按保留期清理</el-button>
          </div>
          <el-table :data="logs" size="small" v-loading="logsLoading"
                    @row-click="(r: any) => openLog(r)">
            <el-table-column prop="id" label="#" width="70" />
            <el-table-column label="模块" width="120">
              <template #default="{ row }">{{ MODULE_LABELS[row.module] || row.module }}</template>
            </el-table-column>
            <el-table-column prop="kind_display" label="类型" width="80" />
            <el-table-column label="结果" width="80" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="LOG_STATUS_TYPE[row.status] || 'info'" disable-transitions>
                  {{ row.status_display }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="target" label="目标" min-width="120" show-overflow-tooltip />
            <el-table-column prop="command" label="命令" min-width="220" show-overflow-tooltip />
            <el-table-column prop="created_at" label="时间" width="150" />
          </el-table>
          <el-pagination layout="total, prev, pager, next" :total="logsTotal" :page-size="20"
                         :current-page="logsPage"
                         @current-change="(p: number) => { logsPage = p; loadLogs() }" class="pager" />
        </div>
      </el-tab-pane>

      <!-- 配置审计 -->
      <el-tab-pane label="配置审计" name="audit">
        <div class="glass-card">
          <div class="query-row">
            <el-input v-model="faKey" placeholder="配置键" style="width: 200px" clearable
                      @keyup.enter="auditsPage = 1; loadAudits()" />
            <el-input v-model="faUser" placeholder="操作人" style="width: 140px" clearable
                      @keyup.enter="auditsPage = 1; loadAudits()" />
            <el-button @click="auditsPage = 1; loadAudits()">筛选</el-button>
          </div>
          <el-table :data="audits" size="small">
            <el-table-column prop="created_at" label="时间" width="150" />
            <el-table-column prop="username" label="操作人" width="100" />
            <el-table-column prop="action" label="动作" width="80" />
            <el-table-column prop="key" label="配置键" min-width="200" show-overflow-tooltip />
            <el-table-column prop="result" label="结果" width="80" align="center" />
            <el-table-column prop="detail" label="说明" min-width="180" show-overflow-tooltip />
          </el-table>
          <el-pagination layout="total, prev, pager, next" :total="auditsTotal" :page-size="20"
                         :current-page="auditsPage"
                         @current-change="(p: number) => { auditsPage = p; loadAudits() }" class="pager" />
        </div>
      </el-tab-pane>
    </el-tabs>

    <!-- 留痕详情 -->
    <el-drawer v-model="detailOpen" title="留痕详情" size="560px">
      <template v-if="logDetail">
        <el-descriptions :column="1" size="small" border>
          <el-descriptions-item label="模块 / 类型">
            {{ MODULE_LABELS[logDetail.row.module] || logDetail.row.module }} · {{ logDetail.row.kind_display }}
          </el-descriptions-item>
          <el-descriptions-item label="结果">
            {{ logDetail.row.status_display }}（rc={{ logDetail.row.rc ?? '—' }}，
            耗时 {{ (logDetail.row.duration_ms / 1000).toFixed(1) }}s）
          </el-descriptions-item>
          <el-descriptions-item label="目标">{{ logDetail.row.target || '—' }}</el-descriptions-item>
          <el-descriptions-item label="时间">{{ logDetail.row.created_at }}</el-descriptions-item>
          <el-descriptions-item v-if="logDetail.row.task_ref" label="关联 Ansible 任务">
            {{ logDetail.task ? `${logDetail.task.playbook}（${logDetail.task.status}）` : logDetail.row.task_ref }}
          </el-descriptions-item>
        </el-descriptions>
        <h4 class="sec-title" style="margin-top: 14px">命令原文</h4>
        <pre class="cmd-pre">{{ logDetail.row.command }}</pre>
        <h4 class="sec-title" style="margin-top: 14px">
          输出（头尾留存）
          <el-tag v-if="logDetail.row.truncated" size="small" type="warning" effect="plain">
            已截断（完整输出未留存）
          </el-tag>
        </h4>
        <pre class="cmd-pre">{{ logDetail.row.stdout || '（无输出）' }}</pre>
        <pre v-if="logDetail.row.stderr_tail" class="cmd-pre err">{{ logDetail.row.stderr_tail }}</pre>
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.gap-b { margin-bottom: 12px; }
.summary-line { font-size: 12.5px; margin-top: -4px; }
.query-row { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
.cfg-group { margin-bottom: 10px; }
.edit-cell { display: flex; align-items: center; gap: 6px; }
.mono { font-family: Consolas, monospace; font-size: 12px; }
.pager { margin-top: 12px; justify-content: flex-end; }
.sec-title { font-size: 13.5px; margin: 0 0 8px; }
.cmd-pre {
  margin: 0;
  padding: 10px 12px;
  background: #f7f8fa;
  border-radius: 6px;
  font-size: 12px;
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 320px;
  overflow-y: auto;
}
.cmd-pre.err { color: #c45656; }
</style>
