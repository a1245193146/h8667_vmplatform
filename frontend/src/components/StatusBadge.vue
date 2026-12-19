<script setup lang="ts">
// 结论层组件：三态 + 不参与探测，一眼可读。降级原因（reason_text）
// 不占版面，收进悬浮提示——渐进披露"按需层"的最小形态。
import { computed } from 'vue'

const props = defineProps<{ state: string; reason?: string }>()

const MAP: Record<string, { type: 'success' | 'danger' | 'info' | 'warning'; text: string }> = {
  up: { type: 'success', text: '在线' },
  down: { type: 'danger', text: '离线' },
  unknown: { type: 'info', text: '无法判定' },
  na: { type: 'warning', text: '不参与探测' },
}

const info = computed(() => MAP[props.state] || MAP.unknown)
</script>

<template>
  <el-tooltip :disabled="!reason" :content="reason" placement="top">
    <el-tag :type="info.type" effect="light" size="small" disable-transitions>
      {{ info.text }}
    </el-tag>
  </el-tooltip>
</template>
