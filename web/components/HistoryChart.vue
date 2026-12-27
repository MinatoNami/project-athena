<script setup lang="ts">
const props = defineProps<{ found: number[]; fixed: number[] }>()

const max = computed(() => Math.max(1, ...props.found, ...props.fixed))
const total = (days: number[]) => days.reduce((a, b) => a + b, 0)
const days = computed(() => props.found.map((found, i) => {
  const ago = props.found.length - 1 - i
  const fixed = props.fixed[i] ?? 0
  const when = ago === 0 ? 'Past 24 hours' : ago === 1 ? 'Yesterday' : `${ago} days ago`
  return { ago, found, fixed, title: `${when}: ${found} found, ${fixed} fixed` }
}))
const height = (n: number) => (n ? `${Math.max(6, (n / max.value) * 100)}%` : '0')
</script>

<template>
  <div class="history">
    <div class="totals">
      <span><strong class="tnum">{{ total(found).toLocaleString() }}</strong><span><i class="swatch up" /> found</span></span>
      <span><strong class="tnum">{{ total(fixed).toLocaleString() }}</strong><span><i class="swatch down" /> fixed</span></span>
    </div>
    <div class="plot" role="img" :aria-label="`${total(found)} problems found and ${total(fixed)} fixed in the last ${found.length} days`">
      <span v-for="d in days" :key="d.ago" class="day" :title="d.title">
        <span class="half top"><span class="up" :style="{ height: height(d.found) }" /></span>
        <span class="half"><span class="down" :style="{ height: height(d.fixed) }" /></span>
      </span>
    </div>
    <p class="axis" aria-hidden="true"><span>{{ found.length }} days ago</span><span>Today</span></p>
  </div>
</template>

<style scoped>
.totals { display: flex; gap: 2rem; }
.totals > span { display: flex; flex-direction: column; font-size: var(--fs-sm); color: var(--ink-2); }
.totals strong { font-size: 1.6rem; line-height: 1.2; font-weight: 640; color: var(--ink); }
.swatch { display: inline-block; margin-right: .2rem; }
.up { background: var(--lvl-moderate); }
.down { background: var(--good); }
.plot { display: flex; gap: 3px; height: 6.5rem; margin-top: .8rem; }
.day { flex: 1 1 0; display: flex; flex-direction: column; }
.day:hover { background: var(--plane); }
.half { flex: 1 1 0; display: flex; align-items: flex-start; min-height: 0; }
.half.top { align-items: flex-end; border-bottom: 1px solid var(--line-strong); }
.half > span { width: 100%; }
.half .up { border-radius: 3px 3px 0 0; }
.half .down { border-radius: 0 0 3px 3px; }
.axis { display: flex; justify-content: space-between; margin: .3rem 0 0; font-size: var(--fs-xs); color: var(--ink-muted); }
</style>
