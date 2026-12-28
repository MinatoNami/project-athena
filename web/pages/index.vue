<script setup lang="ts">
useHead({ title: 'Home' })

const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const read = <T,>(key: string, path: string) =>
  useAsyncData(key, () => api<T>(path).catch(() => null))

const [
  { data: software, refresh: refreshSoftware },
  { data: intel, refresh: refreshIntel },
  { data: fleet, refresh: refreshNodes },
  { data: coverage },
  { data: other, refresh: refreshOther },
] = await Promise.all([
  read<Software>('home-software', 'software'),
  read<any>('home-intel', 'intel/sources'),
  read<any>('home-nodes', 'nodes'),
  read<any>('home-coverage', 'coverage'),
  read<any>('home-other', 'kind-findings?limit=1'),
])
useEvents(['findings', 'assets'], () => { refreshSoftware(); refreshOther() })
useEvents(['nodes'], refreshNodes)

const summary = computed(() => homeSummary(software.value ?? null, intel.value?.sources ?? null))
const slices = computed(() => (software.value ? softwareSlices(software.value) : []))
const top = computed(() => software.value?.programs.slice(0, 3) ?? [])
const more = computed(() => (software.value?.programs_total ?? 0) - top.value.length)

const devices = computed<any[]>(() => (fleet.value?.nodes ?? []).filter((n: any) => n.status !== 'revoked'))
const otherLevels = computed(() => {
  const by: Record<string, number> = {}
  for (const counts of Object.values<Record<string, number>>(other.value?.open_counts ?? {})) {
    for (const [severity, n] of Object.entries(counts)) by[severity] = (by[severity] ?? 0) + n
  }
  const levels = levelCounts(by)
  return LEVELS.filter(l => levels[l]).map(l => ({ level: l, n: levels[l] }))
})

const tiles = computed(() => {
  const s = software.value
  if (!s?.total) return []
  const kev = (intel.value?.sources ?? []).some((x: any) => x.name === 'kev' && !x.never_succeeded)
  const fixable = s.programs.length === s.programs_total
    ? s.programs.reduce((a, p) => a + (p.malicious ? 0 : p.problems - p.without_fix), 0) : null
  return [
    { label: 'Problems found', value: s.problems.toLocaleString(), to: '/findings' },
    { label: 'Serious', value: levelCounts(s.levels).serious.toLocaleString(), to: '/findings',
      tone: levelCounts(s.levels).serious ? 'serious' : '' },
    { label: 'Used in real attacks', value: kev ? s.known_exploited.toLocaleString() : 'Unknown',
      to: '/findings?show=kev', tone: s.known_exploited ? 'serious' : '' },
    ...(fixable == null ? [] : [{ label: 'You can fix today', value: Math.min(fixable, s.problems).toLocaleString(), to: '/findings?show=has_fix' }]),
  ]
})

const softwareRead = computed(() => latest(devices.value.map(n => n.collection?.collectors?.list_packages?.completed_at)))
const listsRead = computed(() => latest((intel.value?.sources ?? []).map((s: any) => s.last_success_at)))

const canCheck = computed(() => canOperateNodes(me.value) && devices.value.length > 0)
const checking = ref(false)
const checkNote = ref<{ text: string; failed: boolean } | null>(null)
async function checkNow() {
  checking.value = true
  checkNote.value = null
  const asked = await Promise.allSettled([
    api('intel/refresh', { method: 'POST' }),
    ...devices.value.map(n => api(`nodes/${n.id}/collect`, { method: 'POST' })),
  ])
  const failed = asked.filter(x => x.status === 'rejected').length
  checkNote.value = failed
    ? { text: failed === asked.length ? 'The check could not be started. Try again.' : 'Part of the check could not be started. Try again.', failed: true }
    : { text: 'Checking now. This takes a few minutes, and this page updates by itself.', failed: false }
  checking.value = false
}
useEvents(['jobs'], refreshIntel)

const HOME_STEPS = ['connect', 'feeds', 'stopped', 'checks', 'unread']
const steps = computed(() => nextSteps({
  findings: null, model: null, unclassified: null,
  coverage: coverage.value ?? null, sources: intel.value?.sources ?? null, nodes: fleet.value?.nodes ?? null,
}).filter(s => HOME_STEPS.includes(s.id)))

const ICONS = {
  bad: 'M12 8v5M12 16.2v.1M12 3.5l9 16H3z',
  warn: 'M12 8v5M12 16.2v.1M12 3.5l9 16H3z',
  good: 'M12 3l7 3v5.5c0 4.2-2.9 7.8-7 9.5-4.1-1.7-7-5.3-7-9.5V6zM9.2 12.2l2 2 3.7-4.1',
  quiet: 'M12 20.5a8.5 8.5 0 100-17 8.5 8.5 0 000 17zM12 11.5v4.5M12 8v.1',
}
</script>

<template>
  <div class="page">
    <h1 class="sr-only">Home</h1>

    <section class="hero" :class="summary.tone">
      <span class="shield">
        <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"
             stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="ICONS[summary.tone]" /></svg>
      </span>
      <div class="say">
        <h2>{{ summary.title }}</h2>
        <p>{{ summary.detail }}</p>
        <p v-if="softwareRead || listsRead" class="when">
          <template v-if="softwareRead">Devices checked {{ relativeAge(softwareRead, Date.now()) }}</template>
          <template v-if="softwareRead && listsRead"> · </template>
          <template v-if="listsRead">Problem lists updated {{ relativeAge(listsRead, Date.now()) }}</template>
        </p>
        <p v-if="checkNote" class="checknote" :class="{ failed: checkNote.failed }" role="status">{{ checkNote.text }}</p>
      </div>
      <button v-if="summary.state === 'unknown'" class="btn primary" @click="refreshSoftware()">Try again</button>
      <button v-else-if="canCheck" class="btn" :disabled="checking" @click="checkNow">
        {{ checking ? 'Starting…' : 'Check now' }}
      </button>
    </section>

    <ul v-if="tiles.length" class="tiles">
      <li v-for="t in tiles" :key="t.label">
        <NuxtLink :to="t.to"><strong class="tnum" :class="t.tone">{{ t.value }}</strong><span>{{ t.label }}</span></NuxtLink>
      </li>
    </ul>

    <section v-if="top.length" class="card fixes" aria-labelledby="fix-title">
      <div class="cardhead">
        <h2 id="fix-title">Fix these first</h2>
        <NuxtLink to="/findings">{{ more > 0 ? `See all ${software!.programs_total.toLocaleString()}` : 'See every problem' }}</NuxtLink>
      </div>
      <ol>
        <FixCard v-for="(p, i) in top" :key="programKey(p)" :program="p" :rank="i + 1" />
      </ol>
    </section>

    <div v-if="software?.total" class="grid">
      <section class="card" aria-labelledby="ring-title">
        <h2 id="ring-title">Your software</h2>
        <ChartRing :slices="slices" :total="software.total" :unit="software.total === 1 ? 'program' : 'programs'" />
        <p v-if="software.counts.not_checked" class="note">
          Athena can’t check {{ uncheckedText(software) }} yet, so problems there won’t show up.
        </p>
        <NuxtLink v-if="software.counts.set_aside" to="/findings?include=no_fix,baseline,suppressed" class="all">
          Show {{ software.counts.set_aside.toLocaleString() }} set aside
        </NuxtLink>
      </section>

      <section v-if="software.history" class="card" aria-labelledby="history-title">
        <h2 id="history-title">Last {{ software.history.found.length }} days</h2>
        <HistoryChart :found="software.history.found" :fixed="software.history.fixed" />
      </section>
    </div>

    <div class="grid">
      <section class="card" aria-labelledby="devices-title">
        <h2 id="devices-title">Your devices</h2>
        <p v-if="!fleet" class="note">Your devices could not be loaded.</p>
        <p v-else-if="!devices.length" class="note">No device is connected yet.</p>
        <ul v-else class="devices">
          <li v-for="n in devices.slice(0, 5)" :key="n.id">
            <NuxtLink :to="`/nodes/${n.id}`">
              <span class="dot" :class="n.status === 'reporting' ? 'live' : 'down'" />
              <strong><UntrustedText :text="n.display_name" /></strong>
              <span class="when">{{ deviceStatus(n.status) }}</span>
            </NuxtLink>
          </li>
        </ul>
        <NuxtLink v-if="devices.length > 5" to="/nodes" class="all">See all {{ devices.length }}</NuxtLink>
      </section>

      <section class="card" aria-labelledby="other-title">
        <h2 id="other-title">Other warnings</h2>
        <p v-if="!other" class="note">Other warnings could not be loaded.</p>
        <template v-else-if="other.total">
          <p class="big"><strong class="tnum">{{ other.total.toLocaleString() }}</strong>
            risky {{ other.total === 1 ? 'file or setting' : 'files or settings' }}</p>
          <p class="levels">
            <span v-for="x in otherLevels" :key="x.level"><LevelChip :level="x.level" /> {{ x.n }}</span>
          </p>
          <NuxtLink to="/kind-findings" class="all">See them</NuxtLink>
        </template>
        <p v-else class="note">None found in the files and settings Athena has read.</p>
      </section>
    </div>

    <NextSteps :steps="steps" title="To get a fuller picture" quiet />
  </div>
</template>

<style scoped>
.page { max-width: 1100px; }
.hero { display: flex; align-items: center; gap: 1.1rem; padding: 1.4rem 1.5rem; margin-bottom: 1rem;
        border: 1px solid var(--rule); border-radius: var(--r-xl); background: var(--surface); }
.hero { --tone: var(--ink-muted); }
.hero.bad { --tone: var(--lvl-serious); }
.hero.warn { --tone: var(--lvl-moderate); }
.hero.good { --tone: var(--good); }
.hero.bad, .hero.warn, .hero.good {
  background: color-mix(in srgb, var(--tone) 7%, var(--surface)); border-color: color-mix(in srgb, var(--tone) 35%, var(--rule)); }
.shield { flex-shrink: 0; display: grid; place-items: center; width: 4rem; height: 4rem; border-radius: 50%;
          color: var(--tone); background: color-mix(in srgb, var(--tone) 14%, var(--surface)); }
.hero .when { font-size: var(--fs-sm); margin-top: .5rem; white-space: normal; }
.hero .checknote { font-size: var(--fs-md); color: var(--ink); font-weight: 600; }
.hero .checknote.failed { color: var(--crit); }
.tiles { list-style: none; margin: 0 0 1rem; padding: 0; display: grid; gap: 1rem;
         grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); }
.tiles a { display: flex; flex-direction: column; height: 100%; padding: .9rem 1.1rem; border: 1px solid var(--rule);
           border-radius: var(--r-xl); background: var(--surface); text-decoration: none; color: var(--ink-2); font-size: var(--fs-md); }
.tiles a:hover { border-color: var(--line-strong); }
.tiles strong { font-size: 1.7rem; line-height: 1.25; font-weight: 640; color: var(--ink); }
.tiles strong.serious { color: var(--lvl-serious); }
.card.fixes { margin-bottom: 1rem; padding-bottom: .2rem; }
.fixes ol { list-style: none; margin: 0; padding: 0; }
.cardhead { display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; }
.cardhead h2 { margin-bottom: 0; }
.cardhead a { font-size: var(--fs-md); color: var(--ink); }
.say { flex: 1 1 auto; min-width: 0; }
.hero h2 { margin: 0; font-size: 1.45rem; line-height: 1.25; font-weight: 640; letter-spacing: -.015em;
           text-transform: none; color: var(--ink); text-wrap: balance; }
.hero p { margin: .25rem 0 0; color: var(--ink-2); max-width: 65ch; }
.hero .btn { flex-shrink: 0; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(22rem, 100%), 1fr)); gap: 1rem; margin-bottom: 1rem; }
.card { margin: 0; }
.card h2 { margin: 0 0 1rem; font-size: var(--fs-base); font-weight: 640; letter-spacing: 0; text-transform: none;
           color: var(--ink); }
.note { margin: 1rem 0 0; font-size: var(--fs-sm); color: var(--ink-2); max-width: 60ch; }
h2 + .note { margin-top: 0; }
.all { display: inline-block; margin-top: .8rem; font-size: var(--fs-md); color: var(--ink); }
.devices { list-style: none; margin: 0 -.6rem; padding: 0; }
.devices a { display: flex; align-items: center; gap: .3rem; padding: .5rem .6rem; border-radius: var(--r-md);
             color: var(--ink); text-decoration: none; font-size: var(--fs-md); }
.devices a:hover { background: var(--plane); }
.devices strong { font-weight: 600; overflow-wrap: anywhere; }
.when { margin-left: auto; color: var(--ink-2); font-size: var(--fs-sm); white-space: nowrap; }
.big { margin: 0; color: var(--ink-2); }
.big strong { font-size: 1.6rem; font-weight: 640; color: var(--ink); margin-right: .2rem; }
.levels { display: flex; flex-wrap: wrap; gap: .3rem 1.1rem; margin: .4rem 0 0; font-size: var(--fs-sm); }
@media (max-width: 640px) {
  .hero { flex-wrap: wrap; align-items: flex-start; padding: 1.1rem; }
  .shield { width: 3rem; height: 3rem; }
  .say { flex-basis: calc(100% - 5rem); }
  .tiles { grid-template-columns: 1fr 1fr; gap: .7rem; }
  .hero .btn { width: 100%; min-height: 2.75rem; }
}
</style>
