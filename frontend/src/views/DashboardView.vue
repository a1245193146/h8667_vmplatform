<script setup lang="ts">
// 平台链路看板（新前端阶段一首页）。
// 渐进披露三层规范在此落地：
//   结论层 = 顶部一句话 + KPI + 图表配色；按需层 = 悬浮提示/表格明细；
//   档案层 = 右上"数据说明"抽屉（口径、数据缺口、截断披露全文收进去，一条不删）。
// 口径纪律：层级(tier)、网段桶(bucket)、三态、可用率全部由后端给，前端零推导。
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import * as echarts from 'echarts'
import { useBoardStore } from '../stores/board'
import type { Board, BoardNode } from '../api/types'
import StatusBadge from '../components/StatusBadge.vue'
import CaveatDrawer from '../components/CaveatDrawer.vue'

const board = useBoardStore()
const b = computed<Board | null>(() => board.board)

// ---------------------------------------------------------------- 结论层

const headline = computed(() => {
  const d = b.value
  if (!d) return '正在加载看板数据…'
  if (d.stale) {
    return `探测已停摆：最近一轮距今超过 ${d.stale_after_min} 分钟，以下状态不代表当前事实`
  }
  const s = d.summary
  const avail = s.availability === null ? '不可统计' : `${s.availability}%`
  return `${s.total} 个依赖目标：在线 ${s.up} · 离线 ${s.down} · 无法判定 ${s.unknown} · 近 ${d.window_hours} 小时可用率 ${avail}`
})

// ---------------------------------------------------------------- 告警轮播

const carouselIdx = ref(0)
let carouselTimer: number | undefined

const currentAlert = computed(() => {
  const items = b.value?.carousel || []
  if (!items.length) return null
  return items[carouselIdx.value % items.length]
})

function startCarousel() {
  stopCarousel()
  carouselTimer = window.setInterval(() => {
    const n = b.value?.carousel.length || 0
    if (n) carouselIdx.value = (carouselIdx.value + 1) % n
  }, 5000)
}
function stopCarousel() {
  if (carouselTimer) window.clearInterval(carouselTimer)
  carouselTimer = undefined
}

// ---------------------------------------------------------------- 拓扑与趋势图

const topoEl = ref<HTMLDivElement>()
const trendEl = ref<HTMLDivElement>()
let topoChart: echarts.ECharts | null = null
let trendChart: echarts.ECharts | null = null

const STATE_COLOR: Record<string, string> = {
  up: '#67c23a',
  down: '#f56c6c',
  unknown: '#a8abb2',
  na: '#e6a23c',
}
const STATE_TEXT: Record<string, string> = {
  up: '在线',
  down: '离线',
  unknown: '无法判定',
  na: '不参与探测',
}
const KIND_TEXT: Record<string, string> = {
  declared: '配置声明',
  observed: '观测通信',
  business: '业务归属',
}
const KIND_DASH: Record<string, number[] | undefined> = {
  declared: undefined,
  observed: [6, 4],
  business: [2, 4],
}

const SIZE_BY_CATEGORY: Record<string, number> = {
  platform: 54,
  app: 38,
  service: 34,
  infra: 32,
  ctrl: 30,
  host: 26,
}

// 布局：x 由后端 tier 决定（唯一口径）；层内按 bucket（网段桶）分组堆叠。
function computePositions(nodes: BoardNode[]) {
  const byTier = new Map<number, BoardNode[]>()
  nodes.forEach(n => {
    const arr = byTier.get(n.tier) || []
    arr.push(n)
    byTier.set(n.tier, arr)
  })
  const X0 = 120
  const DX = 250
  const ROW = 44
  const GROUP_GAP = 30
  const pos = new Map<string, { x: number; y: number }>()
  let maxY = 60
  for (const [tier, arr] of byTier) {
    const groups = new Map<string, BoardNode[]>()
    arr.forEach(n => {
      const k = n.bucket || n.id
      const g = groups.get(k) || []
      g.push(n)
      groups.set(k, g)
    })
    let y = 30
    for (const g of groups.values()) {
      g.forEach((n, i) => pos.set(n.id, { x: X0 + tier * DX, y: y + i * ROW }))
      y += g.length * ROW + GROUP_GAP
    }
    maxY = Math.max(maxY, y)
  }
  return { pos, height: Math.max(420, maxY + 40) }
}

const topoHeight = ref(420)

function shortName(name: string) {
  return name.length > 16 ? name.slice(0, 15) + '…' : name
}

function renderTopo() {
  const d = b.value
  if (!d || !topoEl.value) return
  if (!topoChart) topoChart = echarts.init(topoEl.value)
  const { pos, height } = computePositions(d.nodes)
  topoHeight.value = height
  topoEl.value.style.height = `${height}px`

  const esc = (s: string) =>
    (s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')

  nextTick(() => {
    if (!topoChart) return
    topoChart.resize()
    topoChart.setOption(
      {
        animation: false,
        tooltip: {
          confine: true,
          formatter: (p: any) => {
            if (p.dataType === 'node') {
              const n = p.data.raw as BoardNode
              const avail = n.availability === null ? '不可统计' : `${n.availability}%`
              return [
                `<b>${esc(n.name)}</b>`,
                `${esc(n.category_text)}${n.ip ? ` · ${esc(n.ip)}${n.port != null ? ':' + n.port : ''}` : ''}`,
                `状态：<b>${STATE_TEXT[n.state] || n.state}</b>${n.reason_text ? `（${esc(n.reason_text)}）` : ''}`,
                `近窗可用率：${avail}（样本 ${n.samples}）`,
                n.down_streak >= 2 ? `连续离线 ${n.down_streak} 轮` : '',
                n.checked_at ? `本轮检测：${esc(n.checked_at)}` : '',
              ]
                .filter(Boolean)
                .join('<br/>')
            }
            const e = p.data.raw
            return [
              `<b>${esc(KIND_TEXT[e.kind] || e.kind)} 边</b>`,
              `${esc(e.source)} → ${esc(e.target)}`,
              e.label ? esc(e.label) : '',
              e.last_seen ? `最近观测：${esc(e.last_seen)}` : '',
              e.hits ? `命中 ${e.hits} 次` : '',
            ]
              .filter(Boolean)
              .join('<br/>')
          },
        },
        series: [
          {
            type: 'graph',
            layout: 'none',
            roam: true,
            edgeSymbol: ['none', 'arrow'],
            edgeSymbolSize: 6,
            emphasis: { focus: 'adjacency', lineStyle: { width: 3 } },
            label: {
              show: true,
              position: 'bottom',
              fontSize: 10.5,
              color: '#5e6a7c',
            },
            data: d.nodes.map(n => ({
              id: n.id,
              name: n.name,
              x: pos.get(n.id)?.x ?? 0,
              y: pos.get(n.id)?.y ?? 0,
              symbolSize: SIZE_BY_CATEGORY[n.category] || 28,
              itemStyle: {
                color: STATE_COLOR[n.state] || STATE_COLOR.unknown,
                borderColor: 'rgba(255,255,255,.9)',
                borderWidth: 2,
              },
              label: { formatter: () => shortName(n.name) },
              raw: n,
            })),
            links: d.edges.map(e => ({
              source: e.source,
              target: e.target,
              lineStyle: {
                color: STATE_COLOR[e.state] || STATE_COLOR.unknown,
                width: e.kind === 'business' ? 2 : 1.4,
                type: KIND_DASH[e.kind] || 'solid',
                opacity: e.kind === 'observed' ? 0.45 : 0.8,
                curveness: 0.08,
              },
              raw: e,
            })),
          },
        ],
      },
      { notMerge: true },
    )
  })
}

function renderTrend() {
  const d = b.value
  if (!d || !trendEl.value) return
  if (!trendChart) trendChart = echarts.init(trendEl.value)
  const t = d.trend
  trendChart.setOption(
    {
      tooltip: { trigger: 'axis' },
      legend: { data: ['在线', '离线', '无法判定'], top: 0, textStyle: { fontSize: 11 } },
      grid: { left: 44, right: 16, top: 30, bottom: 26 },
      xAxis: {
        type: 'category',
        data: t.map(p => p.time),
        axisLabel: {
          fontSize: 10,
          interval: Math.max(0, Math.floor(t.length / 8) - 1),
        },
      },
      yAxis: { type: 'value', minInterval: 1 },
      series: [
        {
          name: '在线',
          type: 'line',
          stack: 'total',
          areaStyle: { opacity: 0.18 },
          showSymbol: false,
          itemStyle: { color: '#67c23a' },
          data: t.map(p => p.up),
        },
        {
          name: '离线',
          type: 'line',
          stack: 'total',
          areaStyle: { opacity: 0.18 },
          showSymbol: false,
          itemStyle: { color: '#f56c6c' },
          data: t.map(p => p.down),
        },
        {
          name: '无法判定',
          type: 'line',
          stack: 'total',
          areaStyle: { opacity: 0.18 },
          showSymbol: false,
          itemStyle: { color: '#b1b3b8' },
          data: t.map(p => p.unknown),
        },
      ],
    },
    { notMerge: true },
  )
}

function renderCharts() {
  renderTopo()
  renderTrend()
}

function onResize() {
  topoChart?.resize()
  trendChart?.resize()
}

// ---------------------------------------------------------------- 数据说明（档案层）

const caveatSections = computed(() => {
  const d = b.value
  if (!d) return []
  return [
    { title: '口径与数据缺口', items: d.gaps || [] },
    { title: '探测与目标清单', items: d.notes || [] },
    {
      title: '拓扑图例',
      items: [
        '实线 = 配置声明的依赖（平台 → 基础设施 / 控制机 → 各目标）。',
        '虚线 = 防火墙通信关系里观测到的真实通信（仅出站方向，LISTEN 行不画）。',
        '点线 = 业务归属（仅已确认登记的应用；待确认的不画，避免假告警）。',
        '边的颜色跟随对端状态；对端无法判定时边也是灰色，不画成"通的"。',
        `纵向分组按 /24 网段桶折叠；节点分列由配置声明的跳数（tier）决定。`,
      ],
    },
  ]
})

// ---------------------------------------------------------------- 动作与生命周期

const REFRESH_MS = 60000
let refreshTimer: number | undefined

async function refresh() {
  await board.refresh()
  if (board.error) {
    ElMessage.warning(`看板数据刷新失败：${board.error}（将自动重试）`)
  }
}

async function probeNow() {
  try {
    const data = await board.probeNow()
    ElMessage.success(
      `探活任务已提交（触发人 ${data.initiated_by}）。一轮通常几秒完成，本页每 60 秒自动刷新。`,
    )
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

onMounted(() => {
  refresh()
  startCarousel()
  refreshTimer = window.setInterval(refresh, REFRESH_MS)
  window.addEventListener('resize', onResize)
})

onBeforeUnmount(() => {
  stopCarousel()
  if (refreshTimer) window.clearInterval(refreshTimer)
  window.removeEventListener('resize', onResize)
  topoChart?.dispose()
  trendChart?.dispose()
  topoChart = null
  trendChart = null
})

watch(
  () => board.board,
  () => {
    renderCharts()
    startCarousel()
    carouselIdx.value = 0
  },
)

const RUN_STATUS_TEXT: Record<string, string> = {
  success: '成功',
  partial: '部分完成',
  failed: '失败',
  running: '进行中',
}
</script>

<template>
  <div v-loading="board.loading && !b" class="dash">
    <template v-if="b">
      <!-- 顶部：结论层 -->
      <div class="glass-card head">
        <div class="head-main">
          <h2>平台链路总览</h2>
          <p class="headline" :class="{ bad: b.stale }">{{ headline }}</p>
        </div>
        <div class="head-side">
          <div class="muted meta-line">
            更新于 {{ b.generated_at }} · 探测周期 {{ b.interval_min }} 分钟 ·
            下轮预计 {{ b.next_expected }}
          </div>
          <div class="actions">
            <el-button size="small" @click="refresh" :loading="board.loading">刷新</el-button>
            <el-button size="small" type="primary" @click="probeNow" :loading="board.probing">
              立即探活
            </el-button>
            <CaveatDrawer :sections="caveatSections" />
          </div>
        </div>
      </div>

      <!-- 告警轮播：告警在前播报在后（后端已排序），前端只轮播展示 -->
      <div
        v-if="currentAlert"
        class="glass-card carousel"
        @mouseenter="stopCarousel"
        @mouseleave="startCarousel"
      >
        <el-alert
          :key="carouselIdx + '-' + currentAlert.text"
          :type="currentAlert.level === 'bad' ? 'error' : currentAlert.level === 'warn' ? 'warning' : 'info'"
          :title="currentAlert.text"
          :closable="false"
          show-icon
        />
        <div class="dots">
          <span
            v-for="(it, i) in b.carousel"
            :key="i"
            class="dot"
            :class="[it.level, { on: i === carouselIdx % b.carousel.length }]"
            @click="carouselIdx = i"
          />
        </div>
      </div>

      <!-- KPI -->
      <div class="kpi-row">
        <div class="glass-card kpi">
          <div class="kpi-num">{{ b.summary.total }}</div>
          <div class="muted">在板目标</div>
        </div>
        <div class="glass-card kpi">
          <div class="kpi-num" style="color: var(--c-up)">{{ b.summary.up }}</div>
          <div class="muted">在线</div>
        </div>
        <div class="glass-card kpi">
          <div class="kpi-num" style="color: var(--c-down)">{{ b.summary.down }}</div>
          <div class="muted">离线</div>
        </div>
        <div class="glass-card kpi">
          <div class="kpi-num" style="color: var(--c-unknown)">{{ b.summary.unknown }}</div>
          <div class="muted">无法判定</div>
        </div>
        <div class="glass-card kpi">
          <div class="kpi-num">
            {{ b.summary.availability === null ? '—' : b.summary.availability + '%' }}
          </div>
          <div class="muted">近 {{ b.window_hours }}h 可用率</div>
        </div>
        <div class="glass-card kpi">
          <div class="kpi-num" style="font-size: 20px">{{ b.run?.status ? RUN_STATUS_TEXT[b.run.status] || b.run.status : '—' }}</div>
          <div class="muted">最近一轮{{ b.run?.run_at_text ? ' · ' + b.run.run_at_text : '' }}</div>
        </div>
      </div>

      <el-row :gutter="14">
        <el-col :xs="24" :lg="16">
          <div class="glass-card">
            <h3 class="card-title">依赖拓扑
              <span class="muted" style="font-weight: 400">（可拖拽缩放，悬停看详情）</span>
            </h3>
            <div ref="topoEl" class="topo" :style="{ height: topoHeight + 'px' }" />
          </div>
          <div class="glass-card" style="margin-top: 14px">
            <h3 class="card-title">存活趋势（最近 {{ b.trend.length }} 轮）</h3>
            <div ref="trendEl" style="height: 220px" />
          </div>
        </el-col>
        <el-col :xs="24" :lg="8">
          <div class="glass-card">
            <h3 class="card-title">分类状态</h3>
            <el-table :data="b.summary.by_category" size="small" :show-header="true">
              <el-table-column prop="label" label="类别" min-width="86" />
              <el-table-column label="总数" width="52" align="center">
                <template #default="{ row }">{{ row.total }}</template>
              </el-table-column>
              <el-table-column label="状态" min-width="120">
                <template #default="{ row }">
                  <span style="color: var(--c-up)">{{ row.up }}</span>
                  <span class="muted"> / </span>
                  <span style="color: var(--c-down)">{{ row.down }}</span>
                  <span class="muted"> / </span>
                  <span style="color: var(--c-unknown)">{{ row.unknown }}</span>
                </template>
              </el-table-column>
            </el-table>
          </div>
          <div class="glass-card" style="margin-top: 14px">
            <h3 class="card-title">最近探活轮次</h3>
            <el-table :data="b.trend.slice().reverse().slice(0, 10)" size="small">
              <el-table-column prop="time" label="时间" width="86" />
              <el-table-column label="结果" width="76">
                <template #default="{ row }">
                  <el-tag
                    size="small"
                    disable-transitions
                    :type="row.status === 'success' ? 'success' : row.status === 'failed' ? 'danger' : 'warning'"
                  >
                    {{ RUN_STATUS_TEXT[row.status] || row.status }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column label="在/离/疑" min-width="90">
                <template #default="{ row }">
                  <span style="color: var(--c-up)">{{ row.up }}</span>
                  <span class="muted">/</span>
                  <span style="color: var(--c-down)">{{ row.down }}</span>
                  <span class="muted">/</span>
                  <span style="color: var(--c-unknown)">{{ row.unknown }}</span>
                </template>
              </el-table-column>
              <el-table-column label="耗时" width="62" align="right">
                <template #default="{ row }">{{ (row.duration_ms / 1000).toFixed(1) }}s</template>
              </el-table-column>
            </el-table>
          </div>
        </el-col>
      </el-row>
    </template>

    <div v-else-if="board.error" class="glass-card" style="padding: 40px">
      <el-result icon="error" title="看板数据加载失败" :sub-title="board.error">
        <template #extra>
          <el-button type="primary" @click="refresh">重试</el-button>
        </template>
      </el-result>
    </div>
  </div>
</template>

<style scoped>
.dash {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  flex-wrap: wrap;
}
.head-main h2 {
  margin: 0 0 6px;
  font-size: 19px;
}
.headline {
  margin: 0;
  font-size: 14px;
  color: #3d4a5c;
}
.headline.bad {
  color: var(--c-down);
  font-weight: 600;
}
.head-side {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 8px;
}
.meta-line { text-align: right; }
.actions { display: flex; align-items: center; gap: 4px; }
.carousel { position: relative; padding: 10px 14px 20px; }
.dots {
  position: absolute;
  right: 16px;
  bottom: 8px;
  display: flex;
  gap: 6px;
}
.dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: #d3d6dc;
  cursor: pointer;
}
.dot.bad { background: #f2b8b8; }
.dot.warn { background: #f3d7a8; }
.dot.on { box-shadow: 0 0 0 2px rgba(64, 158, 255, 0.35); }
.kpi-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 14px;
}
.kpi { text-align: center; padding: 14px 8px; }
.kpi-num {
  font-size: 26px;
  font-weight: 700;
  line-height: 1.3;
}
.topo { width: 100%; }
</style>
