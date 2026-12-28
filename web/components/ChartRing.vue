<script setup lang="ts">
const props = defineProps<{ slices: Slice[]; total: number; unit: string }>()

const R = 54
const LENGTH = 2 * Math.PI * R
const GAP = 2
const rings = computed(() => arcs(props.slices.map(s => s.value)).map((a, i) => ({
  slice: props.slices[i]!,
  dash: props.slices.length === 1
    ? `${LENGTH} 0`
    : `${Math.max(1, a.length * LENGTH - GAP)} ${LENGTH}`,
  offset: -a.start * LENGTH,
})))
const summary = computed(() =>
  `${props.total.toLocaleString()} ${props.unit}: `
  + props.slices.map(s => `${s.value.toLocaleString()} ${s.label}`).join(', '),
)
</script>

<template>
  <div class="ring">
    <svg viewBox="0 0 132 132" role="img" :aria-label="summary">
      <g fill="none" stroke-width="18" transform="rotate(-90 66 66)">
        <circle v-for="r in rings" :key="r.slice.id" cx="66" cy="66" :r="R" :class="`tone-${r.slice.tone}`"
                :stroke-dasharray="r.dash" :stroke-dashoffset="r.offset">
          <title>{{ r.slice.value.toLocaleString() }} {{ r.slice.label }}</title>
        </circle>
      </g>
      <text x="66" y="63" text-anchor="middle" class="n">{{ total.toLocaleString() }}</text>
      <text x="66" y="80" text-anchor="middle" class="u">{{ unit }}</text>
    </svg>
    <ul aria-hidden="true">
      <li v-for="s in slices" :key="s.id">
        <span class="swatch" :class="`tone-${s.tone}`" />
        <strong class="tnum">{{ s.value.toLocaleString() }}</strong> {{ s.label }}
      </li>
    </ul>
  </div>
</template>

<style scoped>
.ring { display: flex; align-items: center; gap: 1.5rem; flex-wrap: wrap; }
svg { width: 9.5rem; height: 9.5rem; flex-shrink: 0; }
.n { font-size: 26px; font-weight: 640; fill: var(--ink); letter-spacing: -.02em; }
.u { font-size: 10.5px; fill: var(--ink-muted); }
circle.tone-bad { stroke: var(--lvl-serious); }
circle.tone-warn { stroke: var(--lvl-moderate); }
circle.tone-good { stroke: var(--good); }
circle.tone-quiet { stroke: var(--ink-muted); }
circle.tone-unknown { stroke: var(--lvl-none); }
ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: .5rem; font-size: var(--fs-md); }
li { display: flex; align-items: center; gap: .45rem; color: var(--ink-2); }
strong { color: var(--ink); font-weight: 640; }
</style>
