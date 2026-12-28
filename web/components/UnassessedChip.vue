<script setup lang="ts">
const props = defineProps<{
  kev?: boolean; score?: number | null; severity?: string | null
  /** How many are not assessed, when others in the same group are. */
  count?: number
}>()
const published = computed(() => publishedSeverity(props.score, props.severity))
</script>

<template>
  <span class="unassessed">
    <span class="state">
      <template v-if="count">{{ count }} </template>not assessed
      <span v-if="kev" class="kevflag" title="CISA Known Exploited Vulnerabilities catalogue">KEV</span>
    </span>
    <span v-if="published" class="published">
      published {{ published }}<template v-if="score"> · {{ score }}</template>
    </span>
  </span>
</template>

<style scoped>
.unassessed { display: inline-flex; flex-direction: column; align-items: flex-start; gap: .2rem; }
.state {
  font-size: var(--fs-2xs); color: var(--ink-muted); white-space: nowrap;
  border: 1px dashed var(--line-strong); border-radius: 4px; padding: .1rem .38rem;
}
.published { font-size: var(--fs-2xs); color: var(--ink-2); white-space: nowrap; }
.kevflag { border: 1px solid var(--bad); color: var(--ink); font-weight: 600;
           padding: 0 .22rem; border-radius: 3px; margin-left: .22rem; }
</style>
