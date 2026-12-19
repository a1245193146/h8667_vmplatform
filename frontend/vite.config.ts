import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// 产物直接输出到 Django 的 spa 应用静态目录：
// 部署机零 Node 依赖，staticfiles finder 按老规矩直出（不 collectstatic）。
export default defineConfig({
  base: '/static/spa/',
  plugins: [vue()],
  build: {
    outDir: '../spa/static/spa',
    emptyOutDir: true,
    // element-plus + echarts 全量引入，单 chunk 偏大是刻意的：
    // 内网环境优先保证构建简单可靠，不做按需拆包。
    chunkSizeWarningLimit: 2000,
  },
  server: {
    port: 5173,
    // 本地联调：vite dev server 代理 API 到 Django（后端跑 127.0.0.1:8000）
    proxy: {
      '/api': 'http://127.0.0.1:8000',
      '/logout': 'http://127.0.0.1:8000',
    },
  },
})
