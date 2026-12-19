// 与后端 api/views.py、linkboard/serializers.py 的载荷字段一一对应。
// 改动后端口径时同步这里，前端不做任何二次推导（层级/网段桶都由后端给）。

export type ProbeState = 'up' | 'down' | 'unknown' | 'na'

export interface BoardNode {
  id: string
  name: string
  category: string
  category_text: string
  ip: string
  port: number | null
  state: ProbeState
  reason: string
  reason_text: string
  checked_at: string
  availability: number | null
  samples: number
  down_streak: number
  tier: number
  bucket: string
}

// 边只有两种来源：declared=配置声明的依赖，business=业务归属。
// 原第三种 observed（观测通信）取自已下线的防火墙模块，2026-12 起不再产生。
export type EdgeKind = 'declared' | 'business'

export interface BoardEdge {
  source: string
  target: string
  kind: EdgeKind
  label: string
  confirmed: boolean
  state: ProbeState
}

export interface RunInfo {
  id: number
  run_at: string
  run_at_text: string
  status: string
  error: string
  probe_source: string
  targets_total: number
  up: number
  down: number
  unknown: number
  duration_ms: number
  initiated_by: string
  exec_log_id: number | null
}

export interface CarouselItem {
  level: 'bad' | 'warn' | 'info'
  time: string
  text: string
}

export interface CategorySummary {
  category: string
  label: string
  total: number
  up: number
  down: number
  unknown: number
}

export interface TrendPoint {
  time: string
  up: number
  down: number
  unknown: number
  total: number
  status: string
  duration_ms: number
}

export interface Board {
  generated_at: string
  stale: boolean
  interval_min: number
  stale_after_min: number
  next_expected: string
  run: RunInfo | null
  summary: {
    total: number
    nodes: number
    up: number
    down: number
    unknown: number
    availability: number | null
    by_category: CategorySummary[]
  }
  counts: Record<string, number>
  nodes: BoardNode[]
  edges: BoardEdge[]
  edge_stats: any
  carousel: CarouselItem[]
  trend: TrendPoint[]
  notes: string[]
  gaps: string[]
  window_hours: number
}
