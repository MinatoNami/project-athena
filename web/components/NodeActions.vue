<script setup lang="ts">
import type { Me } from '~/composables/useApi'

const props = defineProps<{
  nodeId: string
  displayName: string
  revoked: boolean
  compact?: boolean
}>()
const emit = defineEmits<{ changed: []; revoked: [] }>()

const { data: me } = useNuxtData<Me | null>('me')
const canCollect = computed(() => canOperateNodes(me.value) && !props.revoked)
const canRevoke = computed(() => canAdministerNodes(me.value) && !props.revoked)

const collecting = ref(false)
const note = ref<{ text: string; failed: boolean } | null>(null)
const revoking = ref(false)

async function collect() {
  collecting.value = true
  note.value = null
  try {
    const res = await api<{ queued: number | string[] }>(`nodes/${props.nodeId}/collect`, { method: 'POST' })
    const n = Array.isArray(res?.queued) ? res.queued.length : Number(res?.queued ?? 0)
    note.value = {
      text: n ? `Queued ${n} ${n === 1 ? 'collection' : 'collections'}.` : 'Already queued.',
      failed: false,
    }
    emit('changed')
  } catch (e: any) {
    note.value = { text: errorDetail(e, 'Collection was not queued.'), failed: true }
  } finally {
    collecting.value = false
  }
}

function onRevoked() {
  revoking.value = false
  emit('revoked')
  emit('changed')
}
</script>

<template>
  <span v-if="canCollect || canRevoke" class="nodeacts" :class="{ compact: props.compact }">
    <button v-if="canCollect" class="btn small" :disabled="collecting" @click="collect">
      {{ collecting ? 'Queuing…' : 'Collect now' }}
    </button>
    <button v-if="canRevoke" class="btn small danger" @click="revoking = true">Revoke</button>
    <span v-if="note" class="note" :class="{ failed: note.failed }" role="status">{{ note.text }}</span>
    <RevokeNodeDialog
      v-if="revoking" :node-id="props.nodeId" :display-name="props.displayName"
      @close="revoking = false" @done="onRevoked"
    />
  </span>
</template>

<style scoped>
.nodeacts { display: inline-flex; flex-wrap: wrap; align-items: center; gap: .4rem; }
.nodeacts.compact { flex-wrap: nowrap; justify-content: flex-end; }
.btn.small { font-size: .72rem; padding: .2rem .5rem; }
.btn.danger { color: var(--crit); }
.note { font-size: .72rem; color: var(--ink-muted); }
.note.failed { color: var(--crit); }
</style>
