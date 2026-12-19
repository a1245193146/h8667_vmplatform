<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Monitor, User, SwitchButton } from '@element-plus/icons-vue'
import { useUserStore } from '../stores/user'

const route = useRoute()
const router = useRouter()
const user = useUserStore()

const active = computed(() => '/' + (route.path === '/app/' || route.path === '/' ? '' : route.path.replace(/^\//, '')))

// 已迁移 = SPA 路由；未迁移 = 外链旧版页面（整页跳转）。
// 每完成一个迁移阶段，把对应项从"外链"挪到"路由"。
const modules = [
  { key: '', label: '平台看板', spa: true },
  { key: 'resize', label: '磁盘扩容', spa: true },
  { key: 'domain', label: '域名配置', spa: true },
  { key: 'tools', label: '服务器工具', spa: true },
  { key: 'change', label: '变更登记', spa: true },
  { key: 'serverops', label: '服务器运维', spa: true },
  { key: 'opsanalysis', label: '运维分析', spa: true },
  { key: 'firewall', label: '防火墙管理', spa: true },
  { key: 'antivirus', label: '病毒检测与隔离', spa: true },
  { key: 'reports', label: '报表管理', spa: true },
  { key: 'sysmanage', label: '系统管理', spa: true },
]

function go(m: (typeof modules)[number]) {
  if (m.spa) {
    router.push('/' + m.key)
  } else if (m.legacy) {
    window.location.href = m.legacy
  }
}

const loggingOut = ref(false)
async function logout() {
  loggingOut.value = true
  try {
    const url = await user.logout()
    window.location.href = url
  } catch {
    loggingOut.value = false
    ElMessage.error('退出失败，请重试或直接关闭浏览器')
  }
}

onMounted(() => {
  user.fetchMe()
  if (!document.title.includes('·')) {
    document.title = '运维平台'
  }
})
</script>

<template>
  <el-container class="layout">
    <el-aside width="208px" class="side glass-card">
      <div class="brand">
        <el-icon :size="20" color="#409eff"><Monitor /></el-icon>
        <span>运维平台</span>
        <el-tag size="small" effect="plain" round style="margin-left: auto">新版</el-tag>
      </div>
      <nav class="menu">
        <a
          v-for="m in modules"
          :key="m.key"
          class="menu-item"
          :class="{ active: m.spa && active === '/' + m.key }"
          href="#"
          @click.prevent="go(m)"
        >
          {{ m.label }}
          <span v-if="!m.spa" class="muted">旧版</span>
        </a>
      </nav>
      <div class="side-foot muted">
        <!-- 旧版页面已 302 收编到本界面（根路由收尾层），不再提供返回入口 -->
        v3 · 全模块已迁入新版
      </div>
    </el-aside>

    <el-container>
      <el-header height="56px" class="top glass-card">
        <div class="crumb">{{ (route.meta.title as string) || '' }}</div>
        <el-dropdown v-if="user.loaded && !user.error" @command="logout">
          <span class="who">
            <el-icon><User /></el-icon>
            {{ user.username || user.account || '已登录' }}
            <el-tag v-if="user.isAdmin" type="warning" size="small" effect="light">管理员</el-tag>
            <el-icon><SwitchButton /></el-icon>
          </span>
          <template #dropdown>
            <el-dropdown-menu>
              <el-dropdown-item command="logout" :disabled="loggingOut">退出登录</el-dropdown-item>
            </el-dropdown-menu>
          </template>
        </el-dropdown>
        <span v-else-if="user.error" class="muted">身份获取失败：{{ user.error }}</span>
      </el-header>
      <el-main class="main">
        <router-view />
      </el-main>
    </el-container>
  </el-container>
</template>

<style scoped>
.layout { height: 100%; }
.side {
  display: flex;
  flex-direction: column;
  margin: 12px 0 12px 12px;
  padding: 14px 10px;
}
.brand {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
  padding: 2px 8px 12px;
  border-bottom: 1px solid rgba(31, 45, 61, 0.08);
}
.menu { display: flex; flex-direction: column; gap: 2px; padding-top: 10px; flex: 1; }
.menu-item {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 9px 12px;
  border-radius: 8px;
  color: var(--c-text);
  text-decoration: none;
  font-size: 13.5px;
}
.menu-item:hover { background: rgba(64, 158, 255, 0.08); }
.menu-item.active {
  background: rgba(64, 158, 255, 0.14);
  font-weight: 600;
}
.side-foot { padding: 8px; border-top: 1px solid rgba(31, 45, 61, 0.08); }
.side-foot a { text-decoration: none; }
.top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin: 12px 12px 0;
}
.crumb { font-weight: 600; }
.who {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  font-size: 13px;
  outline: none;
}
.main { padding: 12px; }
</style>
