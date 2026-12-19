<script setup lang="ts">
// 渐进披露的"档案层"入口（设计规范见 REBUILD.md）：
// 页面主区只留结论级信息；口径说明、数据缺口、截断披露全部收进本抽屉。
// 折叠不等于删除——信息一条不少，想看的人一击可达。
// PDF 出件与审计日志仍保留完整披露文本。
import { computed, ref } from 'vue'
import { InfoFilled } from '@element-plus/icons-vue'

const props = defineProps<{
  sections: Array<{ title: string; items: string[] }>
}>()

const open = ref(false)
const count = computed(() => props.sections.reduce((n, s) => n + s.items.length, 0))
</script>

<template>
  <el-button text size="small" @click="open = true">
    <el-icon><InfoFilled /></el-icon>
    <span style="margin-left: 4px">数据说明{{ count ? `（${count}）` : '' }}</span>
  </el-button>

  <el-drawer v-model="open" title="数据说明" size="400px">
    <div v-for="s in sections" :key="s.title" class="caveat-sec">
      <h4>{{ s.title }}</h4>
      <ul>
        <li v-for="(it, i) in s.items" :key="i">{{ it }}</li>
      </ul>
    </div>
    <el-empty v-if="!count" description="暂无说明" :image-size="64" />
  </el-drawer>
</template>

<style scoped>
.caveat-sec {
  margin-bottom: 18px;
}
.caveat-sec h4 {
  margin: 0 0 8px;
  font-size: 13.5px;
}
.caveat-sec ul {
  margin: 0;
  padding-left: 18px;
  color: #5e6a7c;
  font-size: 12.5px;
  line-height: 1.9;
}
</style>
