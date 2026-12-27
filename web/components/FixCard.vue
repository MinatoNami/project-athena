<script setup lang="ts">
const props = defineProps<{ program: Program; rank?: number; open?: boolean }>()

const shown = ref(!!props.open)
const id = useId()
const by = computed(() => levelCounts(props.program.levels))
const parts = computed(() => LEVELS.filter(l => by.value[l]))
const guide = computed(() => updateGuide(props.program))
const title = computed(() => {
  const p = props.program
  return p.malicious ? `Remove ${p.name}` : p.status === 'no_fix' ? `Wait for ${p.name}` : `Update ${p.name}`
})
const versions = computed(() => {
  const p = props.program
  const from = p.versions.slice(0, 2).join(', ') + (p.versions.length > 2 ? ` +${p.versions.length - 2}` : '')
  if (p.malicious || p.status === 'no_fix' || !p.update_to) return from
  return `${from || 'installed'} → ${p.update_to} or newer`
})
const where = computed(() => {
  const p = props.program
  return [p.devices > 1 && `${p.devices} devices`, p.images && plural(p.images, 'Docker image')].filter(Boolean).join(' and ')
})
const commandAt = computed(() => guide.value.steps.findIndex(s => s.endsWith(':')))

const copied = ref(false)
async function copy() {
  try {
    await navigator.clipboard.writeText(guide.value.command!)
    copied.value = true
    setTimeout(() => { copied.value = false }, 1600)
  } catch {
    copied.value = false
  }
}
</script>

<template>
  <li class="fixcard" :class="{ urgent: program.malicious || program.known_exploited }">
    <div class="row">
      <span v-if="rank" class="rank tnum" aria-hidden="true">{{ rank }}</span>
      <div class="what">
        <h3><UntrustedText :text="title" /></h3>
        <p class="ver">
          <UntrustedText :text="versions" /><template v-if="where"> · in {{ where }}</template>
        </p>
      </div>
      <div class="gain">
        <strong>{{ payoff(program) }}</strong>
        <span class="bar" aria-hidden="true">
          <span v-for="l in parts" :key="l" :class="`lvl-${l}`" :style="{ flexGrow: by[l] }" />
        </span>
        <span class="mix">
          <span v-if="program.known_exploited" class="hot">Used in real attacks</span>
          <template v-else>{{ parts.map(l => `${by[l]} ${LEVEL_LABEL[l].toLowerCase()}`).join(', ') }}</template>
        </span>
      </div>
      <button class="btn" :aria-expanded="shown" :aria-controls="id" @click="shown = !shown">
        {{ shown ? 'Hide steps' : program.malicious ? 'How to remove' : program.status === 'no_fix' ? 'What to do' : 'How to update' }}
      </button>
    </div>
    <div v-if="shown" :id="id" class="guide">
      <ol>
        <li v-for="(s, i) in guide.steps" :key="s">
          {{ guide.command || !s.endsWith(':') ? s : `${s.slice(0, -1)}, using the way you installed it.` }}
          <span v-if="guide.command && i === commandAt" class="cmd">
            <code><UntrustedText :text="guide.command" /></code>
            <button class="btn" @click="copy">{{ copied ? 'Copied' : 'Copy' }}</button>
          </span>
        </li>
      </ol>
      <NuxtLink v-if="!open" :to="{ path: '/findings', query: { program: programKey(program) } }">
        See {{ program.problems === 1 ? 'the problem' : `all ${program.problems} problems` }}
      </NuxtLink>
    </div>
  </li>
</template>

<style scoped>
.fixcard { border-top: 1px solid var(--rule); }
.fixcard:first-child { border-top: 0; }
.row { display: grid; grid-template-columns: auto minmax(0, 1.1fr) minmax(0, 1fr) 9rem; gap: 1rem; align-items: center; padding: 1rem 0; }
.row:not(:has(.rank)) { grid-template-columns: minmax(0, 1.1fr) minmax(0, 1fr) 9rem; }
.rank { width: 1.7rem; height: 1.7rem; border-radius: 50%; display: grid; place-items: center; font-size: var(--fs-sm);
        font-weight: 640; background: var(--plane); border: 1px solid var(--rule); color: var(--ink-2); }
.urgent .rank { background: var(--lvl-serious); border-color: transparent; color: #fff; }
h3 { margin: 0; font-size: var(--fs-base); font-weight: 640; overflow-wrap: anywhere; }
.ver { margin: .1rem 0 0; font-size: var(--fs-sm); color: var(--ink-2); overflow-wrap: anywhere; }
.gain { display: flex; flex-direction: column; gap: .3rem; font-size: var(--fs-sm); }
.gain strong { font-weight: 600; font-size: var(--fs-md); }
.bar { display: flex; gap: 2px; height: .5rem; max-width: 13rem; }
.bar > span { border-radius: 2px; flex-basis: 0; min-width: 4px; }
.mix { color: var(--ink-2); }
.hot { color: var(--crit); font-weight: 600; }
.guide { margin: 0 0 1.1rem 2.7rem; padding: .9rem 1.1rem; border-radius: var(--r-lg); background: var(--plane); font-size: var(--fs-md); }
.guide ol { margin: 0 0 .7rem; padding-left: 1.2rem; display: flex; flex-direction: column; gap: .5rem; max-width: 65ch; }
.guide a { color: var(--ink); }
.cmd { display: flex; align-items: center; gap: .6rem; margin-top: .4rem; }
.cmd code { flex: 1 1 auto; min-width: 0; padding: .45rem .7rem; border: 1px solid var(--rule); border-radius: var(--r-md);
            background: var(--surface); overflow-x: auto; white-space: nowrap; font-size: var(--fs-sm); }
@media (max-width: 720px) {
  .row, .row:not(:has(.rank)) { grid-template-columns: auto minmax(0, 1fr); }
  .row:not(:has(.rank)) { grid-template-columns: minmax(0, 1fr); }
  .gain, .row .btn { grid-column: 1 / -1; }
  .row .btn { min-height: 2.75rem; }
  .guide { margin-left: 0; }
}
</style>
