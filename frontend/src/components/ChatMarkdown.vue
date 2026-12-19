<script setup lang="ts">
// 轻量 markdown 渲染：只处理 ``` 代码块（问答的核心诉求是"逐条复制命令"），
// 其余文本原样展示——Vue 默认转义，业务文本绝不过 v-html。
// 代码块带「复制 / 填入控制台」按钮，fill 事件由父组件接到命令框。
import { computed } from 'vue'
import { ElMessage } from 'element-plus'

const props = defineProps<{ text: string }>()
const emit = defineEmits<{ (e: 'fill', code: string): void }>()

interface Block {
  type: 'text' | 'code'
  body: string
}

const blocks = computed<Block[]>(() => {
  const parts = (props.text || '').split('```')
  const out: Block[] = []
  parts.forEach((p, i) => {
    if (i % 2 === 0) {
      const t = p.replace(/^\n+|\n+$/g, '')
      if (t) out.push({ type: 'text', body: t })
    } else {
      const nl = p.indexOf('\n')
      const body = (nl < 0 ? p : p.slice(nl + 1)).replace(/\n+$/, '')
      if (body) out.push({ type: 'code', body })
    }
  })
  return out
})

async function copy(code: string) {
  try {
    await navigator.clipboard.writeText(code)
    ElMessage.success('已复制命令')
  } catch {
    const ta = document.createElement('textarea')
    ta.value = code
    document.body.appendChild(ta)
    ta.select()
    try {
      document.execCommand('copy')
      ElMessage.success('已复制命令')
    } catch {
      ElMessage.warning('复制失败，请手动选中复制')
    }
    document.body.removeChild(ta)
  }
}

function fill(code: string) {
  emit('fill', code)
  ElMessage.warning('已填入命令框。模型没有执行能力，请核对判级与主机后再下发。', 6)
}
</script>

<template>
  <div class="md">
    <template v-for="(b, i) in blocks" :key="i">
      <div v-if="b.type === 'text'" class="md-text">{{ b.body }}</div>
      <div v-else class="md-code">
        <div class="md-code-bar">
          <el-button size="small" text @click="copy(b.body)">复制</el-button>
          <el-button size="small" text type="primary" @click="fill(b.body)">填入控制台</el-button>
        </div>
        <pre class="md-pre">{{ b.body }}</pre>
      </div>
    </template>
  </div>
</template>

<style scoped>
.md { display: flex; flex-direction: column; gap: 8px; }
.md-text { white-space: pre-wrap; word-break: break-word; line-height: 1.7; }
.md-code { border: 1px solid #e4e7ed; border-radius: 8px; overflow: hidden; }
.md-code-bar {
  display: flex;
  justify-content: flex-end;
  gap: 4px;
  background: #f7f8fa;
  border-bottom: 1px solid #e4e7ed;
  padding: 0 4px;
}
.md-pre {
  margin: 0;
  padding: 10px 12px;
  font-size: 12.5px;
  line-height: 1.6;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>
