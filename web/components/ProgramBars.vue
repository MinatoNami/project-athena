<script setup lang="ts">
const props = defineProps<{ programs: Program[]; actions?: boolean; selected?: string }>()

const max = computed(() => Math.max(1, ...props.programs.map(p => p.problems)))
const rows = computed(() => props.programs.map((p) => {
  const by = levelCounts(p.levels)
  return {
    p, key: programKey(p),
    parts: LEVELS.filter(l => by[l]).map(l => ({ level: l, n: by[l] })),
    width: `${(p.problems / max.value) * 100}%`,
  }
}))
const shown = computed(() => LEVELS.filter(l => rows.value.some(r => r.parts.some(x => x.level === l))))
</script>

<template>
  <div>
    <ul class="programs" :class="{ detailed: actions }">
      <li v-for="r in rows" :key="r.key">
        <NuxtLink :to="{ path: '/findings', query: { program: r.key } }" class="program"
                  :class="{ on: selected === r.key }">
          <span class="name">
            <strong><UntrustedText :text="r.p.name" /></strong>
            <span v-if="actions" class="sub">
              <UntrustedText :text="r.p.versions.slice(0, 2).join(', ') || 'version unknown'" />
              <template v-if="r.p.versions.length > 2"> +{{ r.p.versions.length - 2 }}</template>
              <template v-if="r.p.devices > 1"> · {{ r.p.devices }} devices</template>
            </span>
          </span>
          <span class="track">
            <span class="bar" :style="{ width: r.width }">
              <span v-for="x in r.parts" :key="x.level" :class="`lvl-${x.level}`" :style="{ flexGrow: x.n }"
                    :title="`${x.n} ${LEVEL_LABEL[x.level].toLowerCase()}`" />
            </span>
          </span>
          <span class="count tnum">{{ r.p.problems }}<span class="sr-only">
            {{ r.p.problems === 1 ? 'problem' : 'problems' }}:
            {{ r.parts.map(x => `${x.n} ${LEVEL_LABEL[x.level].toLowerCase()}`).join(', ') }}</span></span>
          <span v-if="actions" class="todo">
            {{ whatToDo(r.p) }}
            <span v-if="r.p.known_exploited" class="hot">Used in real attacks</span>
            <span v-else-if="r.p.without_fix && r.p.status === 'needs_update' && !r.p.malicious" class="sub">
              {{ r.p.without_fix }} of {{ r.p.problems }} not fixed yet
            </span>
          </span>
        </NuxtLink>
      </li>
    </ul>
    <p class="legend" aria-hidden="true">
      <LevelChip v-for="l in shown" :key="l" :level="l" />
    </p>
  </div>
</template>

<style scoped>
.programs { list-style: none; margin: 0 -.6rem; padding: 0; }
.program { display: grid; grid-template-columns: minmax(6rem, 8.5rem) minmax(4rem, 1fr) 1.8rem; gap: .9rem;
           align-items: center; padding: .55rem .6rem; border-radius: var(--r-md); color: var(--ink); text-decoration: none; }
.detailed .program { grid-template-columns: minmax(8rem, 1fr) minmax(5rem, 1.2fr) 1.8rem minmax(11rem, 1.1fr); padding-block: .7rem; }
.program:hover, .program.on { background: var(--plane); }
.program.on { box-shadow: inset 0 0 0 1px var(--line-strong); }
.name { display: flex; flex-direction: column; min-width: 0; font-size: var(--fs-md); }
.name strong { font-weight: 600; overflow-wrap: anywhere; }
.sub { font-size: var(--fs-xs); color: var(--ink-muted); overflow-wrap: anywhere; }
.bar { display: flex; gap: 2px; height: 1.1rem; min-width: .4rem; }
.bar > span { border-radius: 2px; min-width: 3px; flex-basis: 0; }
.count { font-size: var(--fs-md); font-weight: 600; text-align: right; }
.todo { display: flex; flex-direction: column; font-size: var(--fs-md); overflow-wrap: anywhere; }
.hot { color: var(--crit); font-size: var(--fs-xs); font-weight: 600; }
.legend { display: flex; flex-wrap: wrap; gap: .3rem 1rem; margin: .7rem 0 0; color: var(--ink-2); }
@media (max-width: 640px) {
  .detailed .program { grid-template-columns: minmax(0, 1fr) minmax(4rem, 1fr) 1.8rem; }
  .todo { grid-column: 1 / -1; }
}
</style>
