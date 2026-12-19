<script setup lang="ts">
// 报表管理（阶段三）。四条老规矩原样执行：
// 页面永不现算（只读存档行）；同区间定稿默认复用；轮询只拿元信息；
// PDF/打印页直接链接旧端点——同一行存档、同一套数字，SPA 只做摘要视图。
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api/client'
import CaveatDrawer from '../components/CaveatDrawer.vue'

const rows = ref<any[]>([])
const counts = ref<any>({ pending: 0, running: 0, success: 0, failed: 0 })
const loading = ref(false)

const dateRange = ref<[string, string]>(['', ''])
const force = ref(false)
const generating = ref(false)

function defaultRange() {
  const end = new Date()
  const start = new Date(end.getTime() - 29 * 86400000)
  const iso = (d: Date) => d.toISOString().slice(0, 10)
  dateRange.value = [iso(start), iso(end)]
}

async function loadList() {
  loading.value = true
  try {
    const d = await api.get<any>('/api/v1/reports/')
    rows.value = d.items
    counts.value = d.counts
    // 有进行中的报表就每 4 秒跟进一次（与旧详情页节奏一致）
    schedulePoll()
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    loading.value = false
  }
}

let pollTimer: number | undefined
function schedulePoll() {
  stopPoll()
  const inProgress = rows.value.some((r) => r.status === 'pending' || r.status === 'running')
  if (inProgress) {
    pollTimer = window.setInterval(async () => {
      try {
        const d = await api.get<any>('/api/v1/reports/')
        rows.value = d.items
        counts.value = d.counts
        if (!d.items.some((r: any) => r.status === 'pending' || r.status === 'running')) stopPoll()
      } catch { /* 继续重试 */ }
    }, 4000)
  }
}
function stopPoll() {
  if (pollTimer) window.clearInterval(pollTimer)
  pollTimer = undefined
}

async function generate(days?: number) {
  let [start, end] = dateRange.value
  if (days) {
    const e = new Date()
    const s = new Date(e.getTime() - (days - 1) * 86400000)
    const iso = (d: Date) => d.toISOString().slice(0, 10)
    start = iso(s)
    end = iso(e)
    dateRange.value = [start, end]
  }
  if (!start || !end) {
    ElMessage.warning('请选择报表区间')
    return
  }
  generating.value = true
  try {
    const d = await api.post<any>('/api/v1/reports/generate/', {
      start, end, force: force.value,
    })
    if (d.reused) {
      ElMessage.info(d.message)
    } else {
      ElMessage.success(d.message)
    }
    loadList()
    openDetail(d.id)
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    generating.value = false
  }
}

// ---------------------------------------------------------------- 详情

const detailOpen = ref(false)
const detail = ref<any>(null)
const detailLoading = ref(false)

async function openDetail(id: number) {
  detailOpen.value = true
  detailLoading.value = true
  try {
    detail.value = await api.get<any>(`/api/v1/reports/${id}/detail/`)
  } catch (e: any) {
    ElMessage.error(e.message)
    detailOpen.value = false
  } finally {
    detailLoading.value = false
  }
}

const LEVEL_TYPE: Record<string, string> = {
  excellent: 'success', good: 'success', fair: 'warning', poor: 'danger',
}
const STATUS_TYPE: Record<string, string> = {
  success: 'success', failed: 'danger', pending: 'info', running: 'primary',
}

onMounted(() => {
  defaultRange()
  loadList()
})
onBeforeUnmount(stopPoll)
</script>

<template>
  <div class="rp">
    <div class="glass-card">
      <div class="gen-row">
        <el-date-picker
          v-model="dateRange"
          type="daterange"
          range-separator="~"
          start-placeholder="开始"
          end-placeholder="结束"
          value-format="YYYY-MM-DD"
          style="width: 280px"
        />
        <el-button v-for="d in [7, 30, 90]" :key="d" size="small" @click="generate(d)">
          近 {{ d }} 天
        </el-button>
        <el-checkbox v-model="force">强制重新生成</el-checkbox>
        <el-button type="primary" :loading="generating" @click="generate()">生成报表</el-button>
        <span class="muted">
          进行中 {{ counts.pending + counts.running }} · 成功 {{ counts.success }} · 失败 {{ counts.failed }}
        </span>
      </div>
      <el-alert type="info" :closable="false" class="hint"
                title="同一区间默认复用已定稿的那份（数字永不漂移）；要重算必须勾「强制重新生成」。" />
    </div>

    <div class="glass-card" style="margin-top: 14px">
      <el-table :data="rows" size="small" v-loading="loading">
        <el-table-column prop="id" label="#" width="64" />
        <el-table-column prop="period_label" label="区间" min-width="170" />
        <el-table-column prop="days" label="天数" width="64" align="center" />
        <el-table-column label="状态" width="90" align="center">
          <template #default="{ row }">
            <el-tag size="small" :type="STATUS_TYPE[row.status] || 'info'" disable-transitions>
              {{ row.status_label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="得分" width="150" align="center">
          <template #default="{ row }">
            <template v-if="row.risk_score !== null">
              <b :style="{ color: row.risk_level === 'poor' ? 'var(--c-down)' : row.risk_level === 'fair' ? 'var(--c-warn)' : 'var(--c-up)' }">
                {{ row.risk_score }}
              </b>
              <span class="muted">（{{ row.risk_level_label }}）</span>
            </template>
            <span v-else class="muted">未评</span>
          </template>
        </el-table-column>
        <el-table-column prop="generated_by" label="触发人" width="100" />
        <el-table-column prop="created_at" label="生成时间" width="150" />
        <el-table-column label="操作" width="200" fixed="right">
          <template #default="{ row }">
            <el-button size="small" type="primary" plain @click="openDetail(row.id)">详情</el-button>
            <el-button v-if="row.can_pdf" size="small" type="success" plain tag="a"
                       :href="`/reports/${row.id}/pdf/`">导出 PDF</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- 详情抽屉：摘要视图（完整六节版式在打印页，同一行存档同一套数） -->
    <el-drawer v-model="detailOpen" title="报表摘要" size="620px">
      <div v-loading="detailLoading">
        <template v-if="detail">
          <template v-if="!detail.ready">
            <el-result icon="info" :title="detail.snapshot.status_label"
                       :sub-title="detail.snapshot.error || '生成中或未完成；列表页每 4 秒自动跟进状态。'" />
          </template>
          <template v-else-if="detail.payload">
            <div class="score-card glass-card">
              <div class="score-num">{{ detail.snapshot.risk_score }}</div>
              <div>
                <el-tag :type="LEVEL_TYPE[detail.snapshot.risk_level] || 'warning'" effect="dark">
                  {{ detail.snapshot.risk_level_label }}
                </el-tag>
                <div class="muted" style="margin-top: 6px">
                  {{ detail.snapshot.period_label }} · 证据覆盖率
                  {{ detail.payload.score?.coverage_pct ?? '—' }}%
                </div>
              </div>
            </div>
            <el-alert v-if="detail.payload.headline" type="info" :closable="false" class="hint"
                      :title="detail.payload.headline" />

            <div class="head-flex">
              <h4 class="sec-title" style="margin: 0">分模块指标</h4>
              <CaveatDrawer :sections="[
                { title: '数据缺口', items: detail.payload.gaps || [] },
                { title: '口径', items: [
                    '分母为 0 一律「不可统计」，绝不补 0；缺数据项不扣分也不给分。',
                    '未判定部分不代表没有问题，只代表没采到证据；覆盖率低于 60% 不评级。',
                    '本页为摘要视图；完整六节版式与图表见打印页（同一行存档，数字同源）。',
                  ] },
              ]" />
            </div>
            <el-collapse>
              <el-collapse-item v-for="b in detail.payload.blocks || []" :key="b.key"
                                :title="b.title" :name="b.key">
                <div class="kpi-grid">
                  <div v-for="it in b.items || []" :key="it.key" class="kpi-cell">
                    <div class="muted">{{ it.label }}</div>
                    <div class="kpi-val">
                      <template v-if="it.value === null || it.value === undefined">
                        <span class="na">不可统计</span>
                      </template>
                      <template v-else>{{ it.value }}<span class="muted">{{ it.unit }}</span></template>
                    </div>
                    <div v-if="it.hint" class="muted kpi-hint">{{ it.hint }}</div>
                  </div>
                </div>
              </el-collapse-item>
            </el-collapse>

            <h4 class="sec-title" style="margin-top: 16px">下一步建议</h4>
            <ul class="advice-list">
              <li v-for="(a, i) in detail.payload.advice || []" :key="i">
                <el-tag size="small" :type="a.level === 'high' ? 'danger' : a.level === 'mid' ? 'warning' : 'info'"
                        effect="plain" style="margin-right: 6px">{{ a.code || '建议' }}</el-tag>
                {{ a.text }}
              </li>
              <li v-if="!(detail.payload.advice || []).length" class="muted">本期无建议</li>
            </ul>

            <div class="full-links">
              <el-button type="primary" tag="a" :href="detail.print_url" target="_blank">
                打开完整版式（打印页）
              </el-button>
              <el-button v-if="detail.snapshot.can_pdf" type="success" tag="a" :href="detail.pdf_url">
                导出 PDF
              </el-button>
            </div>
          </template>
        </template>
      </div>
    </el-drawer>
  </div>
</template>

<style scoped>
.gen-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.hint { margin-top: 10px; }
.score-card { display: flex; align-items: center; gap: 18px; padding: 14px 20px; }
.score-num { font-size: 44px; font-weight: 800; line-height: 1; }
.head-flex { display: flex; align-items: center; justify-content: space-between; margin: 16px 0 10px; }
.sec-title { font-size: 13.5px; margin: 0 0 10px; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(130px, 1fr)); gap: 10px; }
.kpi-val { font-size: 17px; font-weight: 700; margin-top: 2px; }
.kpi-hint { font-size: 11.5px; margin-top: 2px; }
.na { color: var(--c-unknown); font-weight: 400; font-size: 13px; }
.advice-list { margin: 0; padding-left: 18px; font-size: 13px; line-height: 2; color: #3d4a5c; }
.full-links { margin-top: 18px; display: flex; gap: 10px; }
</style>
