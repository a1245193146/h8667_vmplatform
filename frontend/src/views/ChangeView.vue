<script setup lang="ts">
// 变更登记（收尾阶段补齐）：登记制不是审批制——提交即入册，
// 级别由后端按变更类型自动判定（重大/一般/例行）。全员可见全部记录（旧页口径）。
import { onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api/client'

const tab = ref('new')

const form = ref({
  serial_no: '', change_type: '', server_ip: '',
  reason: '', impact_scope: '', rollback_plan: '',
})
const changeTypes = ref<Array<{ value: string; label: string }>>([])
const submitting = ref(false)

const LEVEL_TYPE: Record<string, string> = {
  major: 'danger', normal: 'warning', routine: 'info',
}
const LEVEL_TEXT: Record<string, string> = {
  major: '重大', normal: '一般', routine: '例行',
}

async function submit() {
  submitting.value = true
  try {
    const row = await api.post<any>('/api/v1/resize/change/', form.value)
    ElMessage.success(`变更 ${row.serial_no} 已登记（级别：${LEVEL_TEXT[row.level] || row.level}）`)
    form.value = { serial_no: '', change_type: '', server_ip: '', reason: '', impact_scope: '', rollback_plan: '' }
    tab.value = 'list'
    loadList()
  } catch (e: any) {
    ElMessage.error(e.message)
  } finally {
    submitting.value = false
  }
}

const items = ref<any[]>([])
const total = ref(0)
const page = ref(1)

async function loadList() {
  try {
    const d = await api.get<any>(`/api/v1/resize/change/list/?page=${page.value}`)
    items.value = d.items
    total.value = d.total
    if (d.change_types) changeTypes.value = d.change_types
  } catch (e: any) {
    ElMessage.error(e.message)
  }
}

function onTab(name: string) {
  if (name === 'list') loadList()
}

onMounted(loadList)
</script>

<template>
  <div class="chg">
    <el-tabs v-model="tab" @tab-change="onTab">
      <el-tab-pane label="变更登记" name="new">
        <div class="glass-card">
          <el-form label-width="100px" style="max-width: 620px">
            <el-form-item label="变更单号">
              <el-input v-model="form.serial_no" placeholder="例如 CHG-20261024-01" style="width: 260px" />
            </el-form-item>
            <el-form-item label="变更类型">
              <el-select v-model="form.change_type" placeholder="选择类型（级别由系统自动判定）" style="width: 280px">
                <el-option v-for="t in changeTypes" :key="t.value" :value="t.value" :label="t.label" />
              </el-select>
            </el-form-item>
            <el-form-item label="涉及服务器">
              <el-input v-model="form.server_ip" placeholder="IP/主机名，多台用英文逗号分隔" />
            </el-form-item>
            <el-form-item label="变更原因">
              <el-input v-model="form.reason" type="textarea" :rows="3" />
            </el-form-item>
            <el-form-item label="影响范围">
              <el-input v-model="form.impact_scope" type="textarea" :rows="2"
                        placeholder="影响的业务/系统/时间段" />
            </el-form-item>
            <el-form-item label="回退方案">
              <el-input v-model="form.rollback_plan" type="textarea" :rows="2"
                        placeholder="选填；留空时系统默认记「恢复快照和配置还原」" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :loading="submitting" @click="submit">登记（立即入册）</el-button>
            </el-form-item>
          </el-form>
        </div>
      </el-tab-pane>

      <el-tab-pane label="变更台账" name="list">
        <div class="glass-card">
          <div class="query-row">
            <el-button size="small" @click="loadList">刷新</el-button>
            <span class="muted">登记制：全员可见全部记录</span>
          </div>
          <el-table :data="items" size="small">
            <el-table-column prop="id" label="#" width="64" />
            <el-table-column prop="serial_no" label="单号" min-width="140" />
            <el-table-column prop="change_type_display" label="类型" width="120" />
            <el-table-column label="级别" width="76" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="LEVEL_TYPE[row.level] || 'info'" disable-transitions>
                  {{ LEVEL_TEXT[row.level] || row.level }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="applicant" label="登记人" width="90" />
            <el-table-column prop="server_ip" label="服务器" min-width="160" show-overflow-tooltip />
            <el-table-column prop="reason" label="原因" min-width="180" show-overflow-tooltip />
            <el-table-column prop="create_time" label="登记时间" width="140" />
          </el-table>
          <el-pagination layout="total, prev, pager, next" :total="total" :page-size="20"
                         :current-page="page"
                         @current-change="(p: number) => { page = p; loadList() }" class="pager" />
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<style scoped>
.query-row { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
.pager { margin-top: 12px; justify-content: flex-end; }
</style>
