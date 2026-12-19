# vmplatform-frontend

新版 SPA(Vue 3 + Vite + TS + Element Plus + ECharts)。架构与迁移计划见项目根 `REBUILD.md`。

```bash
npm install     # 有网环境执行一次
npm run dev     # 开发:http://localhost:5173(/api 已代理到 127.0.0.1:8000)
npm run build   # 构建到 ../spa/static/spa/(产物入库,部署机零 Node)
```

- 入口挂 `/app/`(vue-router history 模式,深链由 spa 应用兜底)。
- 接口统一走 `src/api/client.ts`(同域 fetch,`{ok, data, error}` 信封)。
- 渐进披露三层规范(结论层/按需层/档案层)见 REBUILD.md,新页面必须遵守。
