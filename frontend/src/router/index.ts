import { createRouter, createWebHistory } from 'vue-router'
import MainLayout from '../layouts/MainLayout.vue'

// 迁移策略（绞杀者）：已迁移的模块做 SPA 页面，未迁移的由布局侧边栏
// 直接外链回旧版页面。每完成一个阶段，把对应占位换成真页面、外链撤掉。
const router = createRouter({
  history: createWebHistory('/app/'),
  routes: [
    {
      path: '/',
      component: MainLayout,
      children: [
        {
          path: '',
          name: 'dashboard',
          component: () => import('../views/DashboardView.vue'),
          meta: { title: '平台看板' },
        },
        {
          path: 'resize',
          name: 'resize',
          component: () => import('../views/ResizeView.vue'),
          meta: { title: '磁盘扩容' },
        },
        {
          path: 'domain',
          name: 'domain',
          component: () => import('../views/DomainView.vue'),
          meta: { title: '域名配置' },
        },
        {
          path: 'tools',
          name: 'tools',
          component: () => import('../views/ServerToolsView.vue'),
          meta: { title: '服务器工具' },
        },
        {
          path: 'change',
          name: 'change',
          component: () => import('../views/ChangeView.vue'),
          meta: { title: '变更登记' },
        },
        {
          path: 'serverops',
          name: 'serverops',
          component: () => import('../views/ServeropsView.vue'),
          meta: { title: '服务器运维' },
        },
        {
          path: 'opsanalysis',
          name: 'opsanalysis',
          component: () => import('../views/OpsanalysisView.vue'),
          meta: { title: '运维分析' },
        },
        {
          path: 'firewall',
          name: 'firewall',
          component: () => import('../views/FirewallView.vue'),
          meta: { title: '防火墙管理' },
        },
        {
          path: 'antivirus',
          name: 'antivirus',
          component: () => import('../views/AntivirusView.vue'),
          meta: { title: '病毒检测与隔离' },
        },
        {
          path: 'reports',
          name: 'reports',
          component: () => import('../views/ReportsView.vue'),
          meta: { title: '报表管理' },
        },
        {
          path: 'sysmanage',
          name: 'sysmanage',
          component: () => import('../views/SysmanageView.vue'),
          meta: { title: '系统管理' },
        },
        { path: ':pathMatch(.*)*', redirect: { name: 'dashboard' } },
      ],
    },
  ],
})

export default router
