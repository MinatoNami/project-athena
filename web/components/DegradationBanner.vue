<script setup lang="ts">
const props = defineProps<{ text: string; to: string; action: string }>()
</script>

<template>
  <section class="degraded" role="status" aria-live="polite">
    <span class="mark" aria-hidden="true">!</span>
    <p>{{ props.text }}</p>
    <NuxtLink :to="props.to" class="go">{{ props.action }}</NuxtLink>
  </section>
</template>

<style scoped>
.degraded {
  display: flex; align-items: center; gap: .7rem; padding: .55rem 1.25rem;
  background: var(--surface); border-bottom: 1px solid var(--warn-ink);
  box-shadow: inset 3px 0 0 var(--warn-ink); font-size: .82rem; color: var(--ink);
}
.degraded p { margin: 0; flex-grow: 1; min-width: 0; }
.mark {
  flex-shrink: 0; width: 1.1rem; height: 1.1rem; border-radius: 50%;
  display: inline-flex; align-items: center; justify-content: center;
  background: var(--warn-ink); color: var(--surface); font-weight: 700; font-size: .7rem;
}
.go { flex-shrink: 0; font-weight: 560; color: var(--ink); white-space: nowrap; }
</style>
