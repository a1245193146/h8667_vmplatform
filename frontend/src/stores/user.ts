import { defineStore } from 'pinia'
import { api } from '../api/client'

export const useUserStore = defineStore('user', {
  state: () => ({
    username: '',
    account: '',
    isAdmin: false,
    loaded: false,
    error: '',
  }),
  actions: {
    async fetchMe() {
      try {
        const data = await api.get<{ username: string; account: string; is_admin: boolean }>(
          '/api/v1/me/',
        )
        this.username = data.username
        this.account = data.account
        this.isAdmin = data.is_admin
        this.error = ''
      } catch (e: any) {
        // 会话过期或网关问题：布局里显示占位，具体动作由调用方提示
        this.error = e.message
      } finally {
        this.loaded = true
      }
    },
    async logout(): Promise<string> {
      // 复用旧版 /logout/：后端调 SSO 注销并返回回跳地址
      const resp = await fetch('/logout/', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      })
      let data: any = null
      try {
        data = await resp.json()
      } catch {
        /* ignore */
      }
      return data?.logout_url || '/'
    },
  },
})
