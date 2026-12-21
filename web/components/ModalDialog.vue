<script setup lang="ts">
const props = defineProps<{ title: string; labelId: string }>()
const emit = defineEmits<{ close: [] }>()

const dialog = ref<HTMLElement | null>(null)
let returnTo: HTMLElement | null = null

function focusables(): HTMLElement[] {
  return [...(dialog.value?.querySelectorAll<HTMLElement>(
    'button:not([disabled]), textarea, select, input, a[href], [tabindex]:not([tabindex="-1"])',
  ) ?? [])]
}

function onKey(e: KeyboardEvent) {
  if (e.key === 'Escape') {
    e.preventDefault()
    emit('close')
    return
  }
  if (e.key !== 'Tab') return
  const items = focusables()
  if (!items.length) return
  const first = items[0]!
  const last = items[items.length - 1]!
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
}

onMounted(() => {
  returnTo = document.activeElement as HTMLElement | null
  nextTick(() => {
    if (!dialog.value?.contains(document.activeElement)) focusables()[0]?.focus()
  })
})
onBeforeUnmount(() => returnTo?.focus?.())
</script>

<template>
  <div class="backdrop" @click.self="emit('close')">
    <div ref="dialog" class="dialog" role="dialog" aria-modal="true" :aria-labelledby="props.labelId"
         @keydown="onKey">
      <h2 :id="props.labelId">{{ props.title }}</h2>
      <slot />
    </div>
  </div>
</template>

<style scoped>
.backdrop {
  position: fixed; inset: 0; background: rgba(0, 0, 0, .45);
  display: flex; align-items: center; justify-content: center; padding: 1.5rem; z-index: 50;
}
.dialog {
  background: var(--surface); border: 1px solid var(--rule); border-radius: 12px;
  padding: 1.25rem 1.4rem; width: min(34rem, 100%); max-height: 90vh; overflow: auto;
  display: flex; flex-direction: column; gap: .85rem;
}
h2 { margin: 0; font-size: 1.05rem; font-weight: 640; letter-spacing: -0.01em;
     text-transform: none; color: var(--ink); }
</style>
