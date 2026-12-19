import { defineStore } from 'pinia'
import { api } from '../api/client'
import type { Board } from '../api/types'

export const useBoardStore = defineStore('board', {
  state: () => ({
    board: null as Board | null,
    error: '',
    loading: false,
    lastFetchedAt: 0,
    probing: false,
  }),
  actions: {
    async refresh() {
      this.loading = true
      try {
        this.board = await api.get<Board>('/api/v1/linkboard/board/')
        this.error = ''
        this.lastFetchedAt = Date.now()
      } catch (e: any) {
        this.error = e.message
      } finally {
        this.loading = false
      }
    },
    async probeNow() {
      this.probing = true
      try {
        const data = await api.post<{ submitted: boolean; initiated_by: string }>(
          '/api/v1/linkboard/probe-now/',
        )
        return data
      } finally {
        this.probing = false
      }
    },
  },
})
