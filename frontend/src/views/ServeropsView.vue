<script setup lang="ts">
// 服务器运维控制台（阶段二）：命令 + 实时判级 + 批量下发 + 流式问答。
// 服务端纪律全部保留：判级/权限/原因在下发时后端重算；用户看到的命令串
// （resolved_command 回显）必须等于将要下发的。问答走 SSE 打字机，
// EventSource 断开自动兜底刷新（事实在库里，不在连接里）。
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Promotion, RefreshLeft } from '@element-plus/icons-vue'
import { api } from '../api/client'
import { useUserStore } from '../stores/user'
import ChatMarkdown from '../components/ChatMarkdown.vue'

const user = useUserStore()

// ---------------------------------------------------------------- 引导数据

const hosts = ref<any[]>([])
const timeouts = ref<number[]>([300])
const defaultTimeout = ref(300)
const recipes = ref<Record<string, Array<[string, string]>>>({ windows: [], linux: [] })
const llm = ref({ enabled: false, reason: '', model: '' })
const isAdmin = ref(false)

async function bootstrap() {
  try {
    const data = await api.get<any>('/api/v1/serverops/bootstrap/')
    hosts.value = data.hosts || []
    timeouts.value = data.timeouts || [300]
    defaultTimeout.value = data.default_timeout || 300
    recipes.value = data.recipes || { windows: [], linux: [] }
    llm.value = data.llm || { enabled: false, reason: '', model: '' }
    isAdmin.value = data.is_admin
  } catch (e: any) {
    ElMessage.error('控制台数据加载失败：' + e.message)
    return
  }
  // Linux 主机在另一个 inventory 配置文件里（inventory 同步只收 [windows] 组），
  // 首次读取要 SSH 控制机，故异步补齐、不阻塞首屏。
  try {
    const d = await api.get<any>('/api/v1/serverops/hosts-linux/')
    hosts.value = hosts.value.concat(d.items || [])
  } catch {
    /* Linux 清单读取失败不影响 Windows 选项与手输 IP */
  }
}

// ---------------------------------------------------------------- 控制台表单

const osType = ref<'windows' | 'linux'>('windows')
const mode = ref<'powershell' | 'win_cmd' | 'shell'>('powershell')
const targets = ref<string[]>([])
const command = ref('')
const reason = ref('')
const canary = ref('')
const timeoutSec = ref(300)
const become = ref(false)

const hostOptions = computed(() =>
  hosts.value.map((h: any) => ({
    value: h.ip,
    label: `${h.ip}${h.hostname ? ' · ' + h.hostname : ''}`,
    os: h.os_guess || '',
  })),
)

function onOsChange() {
  mode.value = osType.value === 'linux' ? 'shell' : 'powershell'
  classifyNow()
}

// ---------------------------------------------------------------- 实时判级

const classifyRes = ref<any>(null)
let classifyTimer: number | undefined

const TIER_TYPE: Record<string, string> = { L1: 'success', L2: 'warning', L3: 'danger' }
const TIER_TEXT: Record<string, string> = {
  L1: 'L1 只读',
  L2: 'L2 写入/变更',
  L3: 'L3 危险操作',
}

function scheduleClassify() {
  if (classifyTimer) window.clearTimeout(classifyTimer)
  classifyTimer = window.setTimeout(classifyNow, 350)
}

async function classifyNow() {
  const cmd = command.value.trim()
  if (!cmd || !targets.value.length) {
    classifyRes.value = null
    return
  }
  try {
    classifyRes.value = await api.post<any>('/api/v1/serverops/classify/', {
      command: cmd,
      targets: targets.value,
      os_type: osType.value,
      mode: mode.value,
      become: become.value,
    })
  } catch {
    classifyRes.value = null
  }
}

const canSubmit = computed(() => {
  const c = classifyRes.value
  if (!c || !command.value.trim() || !targets.value.length) return false
  if (!c.allowed) return false
  if (c.needs_reason && reason.value.trim().length < 4) return false
  return true
})

// ---------------------------------------------------------------- 下发

const submitting = ref(false)

async function submitJob() {
  const c = classifyRes.value
  if (!c) return
  const tip =
    `${c.tier}（${c.label}）· ${targets.value.length} 台${osType.value === 'windows' ? ' Windows' : ' Linux'} 机器` +
    (canary.value ? `，先灰度 ${canary.value}` : '') +
    `，超时 ${timeoutSec.value}s`
  try {
    await ElMessageBox.confirm(tip, '下发前确认', {
      type: c.tier === 'L3' ? 'error' : 'warning',
      confirmButtonText: '确认下发',
      cancelButtonText: '再想想',
    })
  } catch {
    return
  }
  submitting.value = true
  try {
    const data = await api.post<any>('/api/v1/serverops/jobs/', {
      command: command.value.trim(),
      targets: targets.value,
      os_type: osType.value,
      mode: mode.value,
      become: become.value,
      canary: canary.value,
      reason: reason.value.trim(),
      timeout_sec: timeoutSec.value,
    })
    ElMessage.success(`任务 #${data.id} 已提交（${data.tier}），正在执行`)
    openJob(data.id)
    loadJobs()
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    submitting.value = false
  }
}

function fillCommand(cmd: string) {
  command.value = cmd
  scheduleClassify()
}

// ---------------------------------------------------------------- 任务列表/详情

const jobs = ref<any[]>([])
const jobsTotal = ref(0)
const jobsPage = ref(1)

async function loadJobs() {
  try {
    const data = await api.get<any>(`/api/v1/serverops/jobs/list/?page=${jobsPage.value}`)
    jobs.value = data.items
    jobsTotal.value = data.total
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

const JOB_STATUS_TYPE: Record<string, string> = {
  success: 'success',
  partial: 'warning',
  failed: 'danger',
  aborted: 'danger',
  pending: 'info',
  running: 'primary',
}

const jobOpen = ref(false)
const jobDetail = ref<any>(null)
let jobTimer: number | undefined

async function openJob(id: number) {
  jobOpen.value = true
  await loadJob(id)
}

async function loadJob(id: number) {
  try {
    const data = await api.get<any>(`/api/v1/serverops/jobs/${id}/`)
    jobDetail.value = data
    stopJobPoll()
    if (!data.finished) {
      jobTimer = window.setInterval(async () => {
        const d = await api.get<any>(`/api/v1/serverops/jobs/${id}/`)
        jobDetail.value = d
        if (d.finished) stopJobPoll()
      }, 3000)
    }
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

function stopJobPoll() {
  if (jobTimer) window.clearInterval(jobTimer)
  jobTimer = undefined
}

const RESULT_TYPE: Record<string, string> = {
  ok: 'success',
  failed: 'danger',
  unreachable: 'danger',
  skipped: 'info',
}

// ---------------------------------------------------------------- 问答（SSE）

interface ChatMsg {
  id: number
  role: string
  content: string
  status: string
  error: string
  model: string
  latency_ms: number
  thinkChars: number
}

const chatMsgs = ref<ChatMsg[]>([])
const chatInput = ref('')
const chatSending = ref(false)
const chatBox = ref<HTMLDivElement>()
let es: EventSource | null = null

function scrollChat() {
  nextTick(() => {
    if (chatBox.value) chatBox.value.scrollTop = chatBox.value.scrollHeight
  })
}

async function loadChat() {
  try {
    const data = await api.get<any>('/api/v1/serverops/chat/messages/')
    chatMsgs.value = (data.items || []).map((m: any) => ({ ...m, thinkChars: 0 }))
    scrollChat()
    // 刷新/断流时接续未完成的回答：从缓冲重放，打字机继续
    const pending = chatMsgs.value.find((m) => m.role === 'assistant' && m.status === 'pending')
    if (pending) openStream(pending.id, true)
  } catch {
    /* 会话加载失败不阻塞页面 */
  }
}

async function newSession() {
  try {
    await api.post('/api/v1/serverops/chat/reset/')
    closeStream()
    chatMsgs.value = []
    ElMessage.success('已开启新会话')
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

async function send() {
  const text = chatInput.value.trim()
  if (!text) return
  if (chatSending.value) {
    ElMessage.warning('上一条还在生成中，请稍候')
    return
  }
  if (text.length > 8000) {
    ElMessage.warning('问题过长（上限 8000 字符）')
    return
  }
  chatInput.value = ''
  chatMsgs.value.push({ id: 0, role: 'user', content: text, status: 'done', error: '', model: '', latency_ms: 0, thinkChars: 0 })
  const pending: ChatMsg = {
    id: 0, role: 'assistant', content: '', status: 'pending',
    error: '', model: '', latency_ms: 0, thinkChars: 0,
  }
  chatMsgs.value.push(pending)
  chatSending.value = true
  scrollChat()
  try {
    const data = await api.post<any>('/api/v1/serverops/chat/send/', {
      content: text,
      os_type: osType.value,
      host: targets.value[0] || '',
    })
    pending.id = data.id
    if (data.dispatch_error) {
      pending.status = 'failed'
      pending.error = data.dispatch_error
      chatSending.value = false
      return
    }
    openStream(data.id)
  } catch (e: any) {
    pending.status = 'failed'
    pending.error = e.message
    chatSending.value = false
  }
}

function closeStream() {
  if (es) {
    es.close()
    es = null
  }
}

function openStream(id: number, replay = false) {
  closeStream()
  const target = replay
    ? chatMsgs.value.find((m) => m.id === id && m.role === 'assistant')
    : chatMsgs.value[chatMsgs.value.length - 1]
  if (!target) return
  es = new EventSource(`/api/v1/serverops/chat/stream/${id}/`)
  es.addEventListener('delta', (ev) => {
    try {
      target.content += JSON.parse((ev as MessageEvent).data).text || ''
      scrollChat()
    } catch { /* 忽略坏帧 */ }
  })
  es.addEventListener('think', (ev) => {
    try {
      target.thinkChars = JSON.parse((ev as MessageEvent).data).chars || 0
      scrollChat()
    } catch { /* 忽略坏帧 */ }
  })
  es.addEventListener('done', (ev) => {
    let d: any = {}
    try {
      d = JSON.parse((ev as MessageEvent).data)
    } catch { /* 忽略坏帧 */ }
    target.status = d.ok ? 'done' : 'failed'
    target.error = d.error || ''
    target.model = d.model || target.model
    target.latency_ms = d.latency_ms || 0
    if (d.ok && d.text && d.text.length > target.content.length) {
      target.content = d.text // 兜底：整段结果比已累计的长（缓冲丢帧）时以事实源为准
    }
    closeStream()
    chatSending.value = false
    scrollChat()
  })
  es.onerror = () => {
    // 连接层断开：事实在库里。标记等待并稍后拉一次全量对账。
    closeStream()
    if (target.status === 'pending') {
      window.setTimeout(async () => {
        try {
          const data = await api.get<any>('/api/v1/serverops/chat/messages/')
          const fresh = (data.items || []).find((m: any) => m.id === id)
          if (fresh && fresh.status !== 'pending') {
            target.content = fresh.content
            target.status = fresh.status
            target.error = fresh.error
            target.model = fresh.model
            target.latency_ms = fresh.latency_ms
            chatSending.value = false
          } else if (fresh) {
            // 任务仍在生成：重连一次续流
            openStream(id, true)
          }
        } catch { /* 对账失败则等用户手动刷新 */ }
      }, 1500)
    }
  }
}

onMounted(() => {
  bootstrap()
  loadJobs()
  loadChat()
  timeoutSec.value = defaultTimeout.value
})

onBeforeUnmount(() => {
  closeStream()
  stopJobPoll()
  if (classifyTimer) window.clearTimeout(classifyTimer)
})
</script>

<template>
  <div class="sops">
    <el-row :gutter="14">
      <!-- 左：命令控制台 -->
      <el-col :xs="24" :lg="16">
        <div class="glass-card">
          <h3 class="card-title">命令控制台</h3>
          <div class="form-row">
            <el-radio-group v-model="osType" @change="onOsChange">
              <el-radio-button value="windows">Windows</el-radio-button>
              <el-radio-button value="linux">Linux</el-radio-button>
            </el-radio-group>
            <el-select v-if="osType === 'windows'" v-model="mode" style="width: 140px" @change="scheduleClassify">
              <el-option value="powershell" label="PowerShell" />
              <el-option value="win_cmd" label="CMD" />
            </el-select>
            <el-switch
              v-if="osType === 'linux'"
              v-model="become"
              active-text="提权 (sudo)"
              @change="scheduleClassify"
            />
          </div>

          <el-select
            v-model="targets"
            multiple
            filterable
            allow-create
            default-first-option
            :reserve-keyword="false"
            placeholder="选择主机，或直接输入 IP 回车（可多选）"
            style="width: 100%"
            class="host-select"
            @change="scheduleClassify"
          >
            <el-option v-for="h in hostOptions" :key="h.value" :value="h.value" :label="h.label">
              <span>{{ h.label }}</span>
              <el-tag v-if="h.os" size="small" style="margin-left: 8px" effect="plain">{{ h.os }}</el-tag>
            </el-option>
          </el-select>
          <div class="muted" style="margin-bottom: 10px">
            已选 {{ targets.length }} 台
            <template v-if="targets.length >= 200">（已达单次上限 200 台，请分批）</template>
          </div>

          <el-input
            v-model="command"
            type="textarea"
            :rows="5"
            :placeholder="osType === 'windows' ? 'PowerShell 命令…' : 'bash 命令…'"
            @input="scheduleClassify"
          />

          <!-- 判级回显：等级 / 依据 / 实际下发命令串 -->
          <div v-if="classifyRes" class="classify">
            <div class="classify-head">
              <el-tag :type="TIER_TYPE[classifyRes.tier]" effect="dark" size="small">
                {{ TIER_TEXT[classifyRes.tier] || classifyRes.tier }} · {{ classifyRes.label }}
              </el-tag>
              <el-tag v-if="classifyRes.allowed" type="success" size="small" effect="plain">可执行</el-tag>
              <el-tag v-else type="danger" size="small" effect="plain">
                需管理员角色（当前账号无权限）
              </el-tag>
              <el-tag v-if="classifyRes.needs_reason" type="warning" size="small" effect="plain">
                需填执行原因
              </el-tag>
              <el-tag v-if="classifyRes.log_clearing" type="danger" size="small" effect="plain">
                清除事件日志（事故信号）
              </el-tag>
            </div>
            <div v-if="classifyRes.matched?.length" class="muted">
              命中：{{ classifyRes.matched.join('、') }}
            </div>
            <div v-if="classifyRes.unknown?.length" class="muted">
              无法识别的段：{{ classifyRes.unknown.join('、') }}（按写类处理）
            </div>
            <el-collapse v-if="classifyRes.resolved_command" class="resolved">
              <el-collapse-item title="实际下发的完整命令串" name="rc">
                <pre class="cmd-pre">{{ classifyRes.resolved_command }}</pre>
              </el-collapse-item>
            </el-collapse>
          </div>

          <div class="form-row" style="margin-top: 12px">
            <el-select v-model="canary" clearable placeholder="灰度主机（选填）" style="width: 200px">
              <el-option v-for="t in targets" :key="t" :value="t" :label="t" />
            </el-select>
            <el-select v-model="timeoutSec" style="width: 130px">
              <el-option v-for="t in timeouts" :key="t" :value="t" :label="`超时 ${t}s`" />
            </el-select>
            <el-input
              v-if="classifyRes?.needs_reason"
              v-model="reason"
              placeholder="执行原因（L2/L3 必填，进留痕）"
              style="flex: 1"
            />
          </div>

          <div class="form-row">
            <el-button
              type="primary"
              :disabled="!canSubmit"
              :loading="submitting"
              @click="submitJob"
            >
              <el-icon style="margin-right: 4px"><Promotion /></el-icon>下发
            </el-button>
            <span class="muted">判级与权限在下发时由后端重算，以最终结果为准</span>
          </div>

          <!-- 速查 -->
          <el-collapse class="recipes">
            <el-collapse-item :title="`常用命令速查（${osType === 'windows' ? 'Windows' : 'Linux'}，全部 L1 只读）`">
              <el-button
                v-for="[label, cmd] in recipes[osType] || []"
                :key="label"
                size="small"
                style="margin: 0 8px 6px 0"
                @click="fillCommand(cmd)"
              >
                {{ label }}
              </el-button>
            </el-collapse-item>
          </el-collapse>
        </div>

        <!-- 执行记录 -->
        <div class="glass-card" style="margin-top: 14px">
          <div class="query-row">
            <h3 class="card-title" style="margin: 0">执行记录</h3>
            <el-button size="small" @click="loadJobs">刷新</el-button>
          </div>
          <el-table :data="jobs" size="small" @row-click="(r: any) => openJob(r.id)">
            <el-table-column prop="id" label="#" width="64" />
            <el-table-column prop="created_by" label="发起人" width="90" />
            <el-table-column prop="command" label="命令" min-width="200" show-overflow-tooltip />
            <el-table-column label="判级" width="70" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="TIER_TYPE[row.tier]" disable-transitions>{{ row.tier }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="结果" width="110" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="JOB_STATUS_TYPE[row.status] || 'info'" disable-transitions>
                  {{ row.status_display }}
                </el-tag>
                <span class="muted"> {{ row.ok_count }}/{{ row.target_count }}</span>
              </template>
            </el-table-column>
            <el-table-column prop="created_at" label="时间" width="140" />
          </el-table>
          <el-pagination
            layout="total, prev, pager, next"
            :total="jobsTotal"
            :page-size="20"
            :current-page="jobsPage"
            @current-change="(p: number) => { jobsPage = p; loadJobs() }"
            class="pager"
          />
        </div>
      </el-col>

      <!-- 右：运维问答 -->
      <el-col :xs="24" :lg="8">
        <div class="glass-card chat-card">
          <div class="chat-head">
            <h3 class="card-title" style="margin: 0">运维问答</h3>
            <span class="muted">{{ llm.model || '模型未启用' }}</span>
            <el-button size="small" text @click="newSession">
              <el-icon><RefreshLeft /></el-icon>&nbsp;新会话
            </el-button>
          </div>

          <div ref="chatBox" class="chat-box">
            <el-empty
              v-if="!chatMsgs.length"
              description="问命令怎么写；模型只给命令文本，没有执行能力"
              :image-size="70"
            />
            <div v-for="(m, i) in chatMsgs" :key="i" class="bubble" :class="m.role === 'user' ? 'is-user' : 'is-bot'">
              <ChatMarkdown
                v-if="m.role === 'assistant' && m.status !== 'pending' && m.content"
                :text="m.content"
                @fill="fillCommand"
              />
              <div v-else-if="m.role === 'assistant' && m.status === 'pending'">
                <div v-if="m.content" class="stream-text">{{ m.content }}</div>
                <div v-if="m.thinkChars" class="muted">思考中 · 已想 {{ m.thinkChars }} 字…</div>
                <div v-else class="muted">思考中…</div>
              </div>
              <div v-else-if="m.role === 'assistant' && m.status === 'failed'" class="chat-error">
                回答失败：{{ m.error || '未知错误' }}
              </div>
              <template v-else>{{ m.content }}</template>
              <div v-if="m.role === 'assistant' && m.status === 'done'" class="muted chat-meta">
                {{ m.model ? m.model + ' · ' : '' }}{{ (m.latency_ms / 1000).toFixed(1) }}s
              </div>
            </div>
          </div>

          <div class="chat-input">
            <el-input
              v-model="chatInput"
              type="textarea"
              :rows="2"
              :disabled="!llm.enabled"
              :placeholder="llm.enabled ? '例如：怎么看 Windows 上次异常关机的日志？' : `大模型未启用：${llm.reason}`"
              @keydown.enter.exact.prevent="send"
            />
            <el-button type="primary" :loading="chatSending" :disabled="!llm.enabled" @click="send">
              提问
            </el-button>
          </div>
        </div>
      </el-col>
    </el-row>

    <!-- 任务详情抽屉 -->
    <el-drawer v-model="jobOpen" title="执行明细" size="620px" @closed="stopJobPoll">
      <template v-if="jobDetail">
        <el-descriptions :column="2" size="small" border>
          <el-descriptions-item label="任务号">{{ jobDetail.job.id }}</el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag size="small" :type="JOB_STATUS_TYPE[jobDetail.job.status] || 'info'">
              {{ jobDetail.job.status_display }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="发起人">{{ jobDetail.job.created_by }}</el-descriptions-item>
          <el-descriptions-item label="时间">{{ jobDetail.job.created_at }}</el-descriptions-item>
          <el-descriptions-item label="判级" :span="2">
            {{ jobDetail.job.tier }} · {{ jobDetail.job.command }}
          </el-descriptions-item>
          <el-descriptions-item v-if="jobDetail.job.reason" label="原因" :span="2">
            {{ jobDetail.job.reason }}
          </el-descriptions-item>
        </el-descriptions>

        <el-collapse class="resolved" style="margin-top: 12px">
          <el-collapse-item title="实际下发的完整命令串" name="rc">
            <pre class="cmd-pre">{{ jobDetail.job.resolved_command }}</pre>
          </el-collapse-item>
          <el-collapse-item title="判级依据（tier_detail）" name="td">
            <pre class="cmd-pre">{{ JSON.stringify(jobDetail.job.tier_detail, null, 2) }}</pre>
          </el-collapse-item>
        </el-collapse>

        <h4 class="sec-title">逐台结果（{{ jobDetail.results.length }} 台，全量展开）</h4>
        <el-table :data="jobDetail.results" size="small">
          <el-table-column prop="host" label="主机" min-width="110" />
          <el-table-column label="阶段" width="64" align="center">
            <template #default="{ row }">{{ row.phase === 'canary' ? '灰度' : '全量' }}</template>
          </el-table-column>
          <el-table-column label="结果" width="76" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="RESULT_TYPE[row.status]" disable-transitions>
                {{ row.status_display }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="rc/耗时" width="100" align="center">
            <template #default="{ row }">{{ row.rc ?? '—' }} / {{ (row.duration_ms / 1000).toFixed(1) }}s</template>
          </el-table-column>
          <el-table-column type="expand">
            <template #default="{ row }">
              <div class="stdout-block">
                <div v-if="row.msg" class="stdout-msg">ansible：{{ row.msg }}</div>
                <pre v-if="row.stdout" class="cmd-pre">{{ row.stdout }}</pre>
                <pre v-if="row.stderr" class="cmd-pre err">{{ row.stderr }}</pre>
                <div v-if="row.truncated" class="muted">输出超长已截断，完整内容见系统管理 · 执行留痕</div>
                <div v-if="!row.stdout && !row.stderr && !row.msg" class="muted">（无输出）</div>
              </div>
            </template>
          </el-table-column>
        </el-table>
        <el-alert
          v-if="jobDetail.job.error"
          type="error"
          :title="jobDetail.job.error"
          :closable="false"
          style="margin-top: 12px"
        />
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.sops { display: flex; flex-direction: column; }
.form-row { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; flex-wrap: wrap; }
.host-select { margin-bottom: 6px; }
.classify {
  margin-top: 10px;
  padding: 10px 12px;
  border: 1px dashed #dcdfe6;
  border-radius: 8px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.classify-head { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
.cmd-pre {
  margin: 0;
  padding: 10px 12px;
  background: #f7f8fa;
  border-radius: 6px;
  font-size: 12px;
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-all;
}
.cmd-pre.err { color: #c45656; }
.recipes { margin-top: 12px; border-top: none; }
.pager { margin-top: 12px; justify-content: flex-end; }
.chat-card { display: flex; flex-direction: column; height: calc(100vh - 160px); min-height: 520px; }
.chat-head { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; }
.chat-head .muted { flex: 1; }
.chat-box { flex: 1; overflow-y: auto; display: flex; flex-direction: column; gap: 10px; padding-right: 4px; }
.bubble {
  max-width: 94%;
  padding: 10px 12px;
  border-radius: 12px;
  font-size: 13px;
  line-height: 1.6;
  word-break: break-word;
}
.bubble.is-user {
  align-self: flex-end;
  background: rgba(64, 158, 255, 0.12);
  white-space: pre-wrap;
}
.bubble.is-bot { align-self: flex-start; background: rgba(255, 255, 255, 0.85); border: 1px solid #eceff3; }
.stream-text { white-space: pre-wrap; }
.chat-error { color: var(--c-down); }
.chat-meta { margin-top: 6px; font-size: 11.5px; }
.chat-input { display: flex; gap: 8px; margin-top: 10px; align-items: flex-end; }
.sec-title { margin: 14px 0 8px; font-size: 13.5px; }
.stdout-block { padding: 4px 8px; display: flex; flex-direction: column; gap: 8px; }
.stdout-msg { color: #b88230; font-size: 12.5px; }
</style>
