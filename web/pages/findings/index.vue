<script setup lang="ts">
useHead({ title: 'Problems' })

const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const route = useRoute()
const router = useRouter()
const start = parseFindingsQuery(route.query)
// Older links named the advisory in the hash.
if (!start.q && route.hash) start.q = safeDecode(route.hash.slice(1))

const includeNoFix = ref(start.include.includes('no_fix'))
const includeBaseline = ref(start.include.includes('baseline'))
const includeSuppressed = ref(start.include.includes('suppressed'))
const query = ref(start.q)
const program = ref(start.program)
const details = useDetails()
const debounced = ref(start.q)
const facets = ref<string[]>(start.facets)
const sort = ref<FindingSort>(start.sort)
const expanded = ref<string | null>(null)
const refreshing = ref(false)
const pages = ref<any[]>([])
const cursor = ref<string | null>(null)
const loadingMore = ref(false)

let debounceTimer: ReturnType<typeof setTimeout> | undefined
watch(query, value => {
  clearTimeout(debounceTimer)
  debounceTimer = setTimeout(() => (debounced.value = value), 250)
})

const view = computed<FindingsView>(() => ({
  q: debounced.value,
  program: program.value,
  facets: facets.value,
  sort: sort.value,
  include: [
    ...(includeNoFix.value ? ['no_fix' as const] : []),
    ...(includeBaseline.value ? ['baseline' as const] : []),
    ...(includeSuppressed.value ? ['suppressed' as const] : []),
  ],
}))
const params = computed(() => findingsApiParams(view.value, !details.value))

const same = (a: FindingsView, b: FindingsView) => findingsApiParams(a) === findingsApiParams(b)
watch(params, () => {
  if (route.path === '/findings' && !same(parseFindingsQuery(route.query), view.value)) {
    router.replace({ query: findingsRouteQuery(view.value) })
  }
})
watch(() => route.query, (q) => {
  if (route.path !== '/findings') return
  const next = parseFindingsQuery(q)
  if (same(next, view.value)) return
  clearTimeout(debounceTimer)
  query.value = debounced.value = next.q
  program.value = next.program
  facets.value = next.facets
  sort.value = next.sort
  includeNoFix.value = next.include.includes('no_fix')
  includeBaseline.value = next.include.includes('baseline')
  includeSuppressed.value = next.include.includes('suppressed')
})

const { data, pending, error, refresh } = await useAsyncData(
  'findings',
  () => api<any>(`findings?${params.value}`),
  { watch: [params] },
)
const { data: intel, refresh: refreshIntelData } = await useAsyncData('intel', () =>
  api<any>('intel/sources').catch(() => null),
)
const { data: coverage } = await useAsyncData('findings-coverage', () =>
  api<any>('coverage').catch(() => null),
)
const { data: software, refresh: refreshSoftware } = await useAsyncData('findings-software', () =>
  api<Software>('software?limit=200').catch(() => null),
)
const programs = computed(() => software.value?.programs ?? [])
const allPrograms = ref(false)
const listed = computed(() => {
  if (program.value) return programs.value.filter(p => programKey(p) === program.value)
  return allPrograms.value ? programs.value : programs.value.slice(0, 10)
})
const narrowed = computed(() => !!(query.value.trim() || facets.value.length || program.value))
function plainLevel(g: any): Level {
  return levelOf(g.level)
}
function plainFix(g: any): string {
  if (g.malicious) return 'Remove it'
  const fixes = new Set<string>((g.instances ?? []).map((i: any) => i.fixed_version).filter(Boolean))
  if (!fixes.size) return 'No update yet'
  return fixes.size === 1 ? `Fixed in ${[...fixes][0]}` : 'Update available'
}
function componentNames(g: any): string {
  const names = [...new Set<string>((g.instances ?? []).map((i: any) => String(i.component).replace(/ \S+$/, '')))]
  return names.slice(0, 2).join(', ') + (names.length > 2 ? ` and ${names.length - 2} more` : '')
}
const emptyReason = computed(() => verdict({
  findings: data.value ?? null, coverage: coverage.value ?? null, sources: intel.value?.sources ?? null,
  nodes: null, model: null, unclassified: null,
}))

watch(data, value => {
  pages.value = value?.groups ?? []
  cursor.value = value?.next_cursor ?? null
  const kept = pages.value.some(g => g.group_key === expanded.value)
  const named = pages.value.find(g => g.vulnerability_id === debounced.value.trim())
  if (!kept) expanded.value = named?.group_key ?? null
}, { immediate: true })

useEvents(['findings'], () => { refresh(); refreshSoftware() })

async function loadMore() {
  if (!cursor.value || loadingMore.value) return
  loadingMore.value = true
  try {
    const next = await api<any>(`findings?${params.value}&cursor=${encodeURIComponent(cursor.value)}`)
    pages.value = [...pages.value, ...(next.groups ?? [])]
    cursor.value = next.next_cursor ?? null
  } finally {
    loadingMore.value = false
  }
}

const exportingVex = ref(false)
const exportNote = ref<string | null>(null)
async function exportVex() {
  exportingVex.value = true
  exportNote.value = null
  try {
    await downloadJson('export/openvex', 'athena.openvex.json')
  } catch (e: any) {
    exportNote.value = e?.data?.detail || 'The VEX document could not be produced.'
  } finally {
    exportingVex.value = false
  }
}

function dueLabel(i: any) {
  if (i.due_on_upgrade) return 'next upgrade'
  return dueText(i.due)
}

const SSVC_RANK: Record<string, number> = { track: 0, 'track*': 1, attend: 2, act: 3 }
function worstSsvc(g: any): string | null {
  if (g.malicious) return null
  let best: string | null = null
  for (const i of g.instances ?? []) {
    if (i.ssvc && (best === null || (SSVC_RANK[i.ssvc] ?? -1) > (SSVC_RANK[best] ?? -1))) best = i.ssvc
  }
  return best
}
function earliestDue(g: any): any | null {
  if (g.malicious) return null
  const dated = (g.instances ?? []).filter((i: any) => i.due)
  if (dated.length) return dated.reduce((a: any, b: any) => (a.due <= b.due ? a : b))
  return (g.instances ?? []).find((i: any) => i.due_on_upgrade) ?? null
}

async function refreshIntel() {
  refreshing.value = true
  exportNote.value = null
  try {
    await api('intel/refresh', { method: 'POST' })
    await refreshIntelData()
  } catch (e: any) {
    exportNote.value = e?.data?.detail || 'The refresh could not be queued. Try again.'
  } finally {
    refreshing.value = false
  }
}

const shown = computed(() => pages.value)

function facetCount(id: string) {
  return data.value?.facets?.[id] ?? { total: 0, matching: 0 }
}

const facetGroups = computed(() => details.value ? technicalFacets.value : [{
  label: 'Show only',
  options: [
    { id: 'kev', label: 'Used in real attacks' },
    { id: 'has_fix', label: 'Has an update' },
    { id: 'no_fix', label: 'No update yet' },
    ...(['malicious', 'assessed', 'unassessed', 'exposure:internet']
      .filter(id => facets.value.includes(id))
      .map(id => ({ id, label: FACET_LABEL[id]! }))),
  ],
}])
const FACET_LABEL: Record<string, string> = {
  malicious: 'Malware', assessed: 'Assessed', unassessed: 'Not assessed', 'exposure:internet': 'Internet-facing',
}
const technicalFacets = computed(() => [
  {
    label: 'Assessment',
    options: [
      { id: 'assessed', label: 'Assessed' },
      { id: 'unassessed', label: 'Not assessed' },
    ],
  },
  {
    label: 'Exploitation',
    options: [
      { id: 'kev', label: 'Known-exploited' },
      { id: 'malicious', label: 'Malicious package' },
      { id: 'exposure:internet', label: 'Internet-facing' },
    ],
  },
  {
    label: 'Fix',
    options: [
      { id: 'has_fix', label: 'Fix published' },
      { id: 'no_fix', label: 'No fix yet' },
    ],
  },
])

function toggle(id: string) {
  const opposite: Record<string, string> = {
    assessed: 'unassessed', unassessed: 'assessed', has_fix: 'no_fix', no_fix: 'has_fix',
  }
  const at = facets.value.indexOf(id)
  if (at !== -1) {
    facets.value.splice(at, 1)
    return
  }
  const other = facets.value.indexOf(opposite[id] ?? '')
  if (other !== -1) facets.value.splice(other, 1)
  facets.value.push(id)
}

function clearAll() {
  program.value = ''
  facets.value = []
  query.value = ''
  debounced.value = ''
}

const { severity } = useChartTheme()

const bands = computed(() =>
  (['critical', 'high', 'medium', 'low', 'informational'] as const)
    .map(name => ({
      label: name,
      value: facetCount(`band:${name}`).matching,
      color: severity.value[name],
    }))
    .filter(r => r.value > 0),
)

const unbanded = computed(() => facetCount('band:unassessed').matching)

function ageLabel(seconds: number | null) {
  if (seconds === null) return 'never'
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`
  if (seconds < 172800) return `${Math.round(seconds / 3600)}h ago`
  return `${Math.round(seconds / 86400)}d ago`
}

function instanceLines(g: any) {
  const families = new Map<string, any[]>()
  for (const i of g.instances ?? []) {
    const family = String(i.asset).replace(/[@:][^@:]*$/, '')
    if (!families.has(family)) families.set(family, [])
    families.get(family)!.push(i)
  }
  return [...families.entries()].map(([family, members]) => ({
    key: family,
    first: members[0],
    members,
    label: members.length > 1 ? `${family} · ${members.length} tags` : members[0].asset,
  }))
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">
        <h1>Problems</h1>
        <p>
          {{ details
            ? 'Grouped by vulnerability. One row is one thing to decide about, however many assets carry it.'
            : 'Known security problems in the software on your devices.' }}
        </p>
      </div>
      <div class="actions">
        <DetailsToggle />
        <button v-if="details" class="btn" :disabled="exportingVex" @click="exportVex"
                title="OpenVEX for every finding: not_affected only where a person decided it">
          {{ exportingVex ? 'Exporting…' : 'Export VEX' }}
        </button>
        <button v-if="details" class="btn" :disabled="refreshing" @click="refreshIntel">
          {{ refreshing ? 'Queuing…' : 'Refresh intelligence' }}
        </button>
      </div>
    </div>

    <p v-if="exportNote" class="err" role="alert">{{ exportNote }}</p>

    <section v-if="listed.length" class="card programs-card" aria-labelledby="programs-title">
      <div class="programs-head">
        <h2 id="programs-title">{{ program ? 'Program' : 'What to update' }}</h2>
        <button v-if="program" class="btn" @click="program = ''">Show all programs</button>
      </div>
      <ol class="fixlist">
        <FixCard v-for="p in listed" :key="programKey(p)" :program="p" :open="!!program" />
      </ol>
      <button v-if="!program && programs.length > 10" class="btn" @click="allPrograms = !allPrograms">
        {{ allPrograms ? 'Show fewer' : `Show ${programs.length === 200 ? 'the first 200' : `all ${programs.length}`}` }}
      </button>
    </section>
    <p v-else-if="program" class="mix">
      Showing one program: <strong><UntrustedText :text="programName(program)" /></strong>.
      <button class="btn" @click="program = ''">Show all programs</button>
    </p>

    <div v-if="data && details" class="statstrip">
      <StatTile
        label="Assessed"
        :value="(data.assessed_count ?? 0).toLocaleString()"
        :of="`of ${(data.instance_count ?? 0).toLocaleString()} findings`"
        :progress="data.instance_count ? data.assessed_count / data.instance_count : null"
        hint="the rest are version matches only"
      />
      <StatTile
        label="Known-exploited"
        :value="facetCount('kev').matching"
        :of="`of ${facetCount('kev').total} in the estate`"
        :status="facetCount('kev').matching ? 'bad' : null"
      />
      <StatTile
        v-if="facetCount('malicious').total"
        label="Malicious packages"
        :value="facetCount('malicious').matching"
        :of="`of ${facetCount('malicious').total} in the estate`"
        status="bad"
      />
      <StatTile
        label="No fix published"
        :value="includeNoFix ? facetCount('no_fix').matching : (data?.no_fix_available_count ?? null)"
        :of="includeNoFix ? 'clock has not started' : 'held out of this list · clock has not started'"
      />
      <p class="caveat">
        A finding that is not assessed is only a version match. Nothing has checked whether
        it runs, can be reached, or can be exploited here.
      </p>
    </div>

    <ChartFrame
      v-if="details && bands.length"
      title="Worst band reached"
      :note="unbanded
        ? `${unbanded.toLocaleString()} more match but have no band — nothing has assessed them`
        : 'across everything the current filters select'"
      :empty="!bands.length"
      :empty-text="unbanded
        ? `All ${unbanded.toLocaleString()} matching groups are unassessed, so none has a band yet.`
        : 'Nothing matches the current filters.'"
      :table="{ columns: ['Band', 'Groups'], rows: bands.map(b => [b.label, b.value]) }"
      class="distribution"
    >
      <ChartBars :rows="bands" unit="groups" summary="Matching finding groups by worst band" />
    </ChartFrame>

    <div v-if="intel && !intel.sources.length" class="mix warn">
      <strong>The lists of known problems have not been downloaded.</strong>
      This page is empty because Athena has nothing to compare with, not because all is well.
    </div>

    <div class="cols">
      <aside class="facets">
        <input v-model="query" class="search" type="search" aria-label="Search problems"
               placeholder="Search a program or problem…">

        <div v-for="fg in facetGroups" :key="fg.label" class="fgroup">
          <div class="lbl">{{ fg.label }}</div>
          <button
            v-for="o in fg.options" :key="o.id" class="facet"
            :class="{ on: facets.includes(o.id) }" :aria-pressed="facets.includes(o.id)"
            :title="`${facetCount(o.id).matching} of ${facetCount(o.id).total} match the current filters`"
            @click="toggle(o.id)"
          >
            <span class="box">{{ facets.includes(o.id) ? '✓' : '' }}</span>
            <span class="fname">{{ o.label }}</span>
            <span class="mono tnum fn">
              {{ facetCount(o.id).matching }}<span
                v-if="facetCount(o.id).matching !== facetCount(o.id).total"
                class="denom">/{{ facetCount(o.id).total }}</span>
            </span>
          </button>
        </div>

        <label v-if="details" class="fgroup toggle">
          <input v-model="includeNoFix" type="checkbox">
          <span>
            Include {{ (data?.no_fix_available_count ?? 0).toLocaleString() }} with no
            update yet
          </span>
        </label>

        <label v-if="data?.baseline_group_count" class="fgroup toggle">
          <input v-model="includeBaseline" type="checkbox">
          <span>
            Include {{ data.baseline_group_count.toLocaleString() }} pre-existing
            <span class="subtle">— the backlog you started from</span>
          </span>
        </label>

        <label v-if="data?.suppressed_group_count" class="fgroup toggle">
          <input v-model="includeSuppressed" type="checkbox">
          <span>
            Include {{ data.suppressed_group_count.toLocaleString() }} you stopped showing
          </span>
        </label>

        <div v-if="details && intel?.sources?.length" class="fgroup sources">
          <div class="lbl">Sources</div>
          <div v-for="s in intel.sources" :key="s.name" class="source">
            <code>{{ s.name }}</code>
            <span :class="s.never_succeeded ? 'bad' : 'muted'">{{ ageLabel(s.age_seconds) }}</span>
          </div>
        </div>
      </aside>

      <section class="results">
        <div class="resulthead">
          <span class="n">
            {{ (data?.matching_group_count ?? 0).toLocaleString() }}
            {{ data?.matching_group_count === 1 ? 'problem' : 'problems' }}
          </span>
          <span class="of">
            {{ !narrowed
              ? (details ? 'no filters applied' : '')
              : `of ${(data?.group_count ?? 0).toLocaleString()}` }}
          </span>
          <div class="seg">
            <button :class="{ on: sort === 'risk' }" :aria-pressed="sort === 'risk'" @click="sort = 'risk'">{{ details ? 'Risk' : 'Most serious' }}</button>
            <button :class="{ on: sort === 'spread' }" :aria-pressed="sort === 'spread'" @click="sort = 'spread'">{{ details ? 'Spread' : 'Most devices' }}</button>
            <button :class="{ on: sort === 'recent' }" :aria-pressed="sort === 'recent'" @click="sort = 'recent'">Newest</button>
          </div>
        </div>

        <RowSkeleton v-if="pending" :rows="6" />

        <StateBlock v-else-if="error" kind="error" title="Cannot reach Athena">
          The dashboard is running but the core service did not answer.
          <template #actions><button class="btn primary" @click="refresh()">Retry</button></template>
        </StateBlock>

        <template v-else-if="!data?.group_count">
          <StateBlock v-if="emptyReason === 'held'" kind="empty" title="Everything found has been set aside">
            {{ plural(heldBack(data), 'problem is', 'problems are') }} kept out of this list. Use
            the Include options to see them.
          </StateBlock>
          <StateBlock v-else-if="emptyReason === 'no-matches'" kind="empty" title="No known problems found">
            {{ (coverage?.assets_total ?? 0) - (coverage?.assets_never_scanned ?? 0) }} of
            {{ plural(coverage?.assets_total, 'item') }} read. Anything Athena has not read could
            still have problems.
            <template #actions><NuxtLink to="/coverage" class="btn">Open coverage</NuxtLink></template>
          </StateBlock>
          <StateBlock v-else-if="emptyReason === 'unchecked'" kind="never" title="Nothing has been checked yet">
            Athena needs a connected device, and the lists of known problems to compare it with.
            <template #actions>
              <NuxtLink v-if="coverage && !coverage.assets_total" to="/nodes" class="btn">Go to devices</NuxtLink>
              <NuxtLink v-else to="/intel" class="btn">See the lists</NuxtLink>
            </template>
          </StateBlock>
          <StateBlock v-else kind="error" title="Athena cannot say why this is empty">
            Coverage or feed status could not be read, so this is not an all-clear.
            <template #actions><button class="btn primary" @click="reloadNuxtApp()">Reload</button></template>
          </StateBlock>
        </template>

        <StateBlock
          v-else-if="!shown.length" kind="empty" title="Nothing matches those filters"
        >
          {{ plural(data?.group_count, 'problem is', 'problems are') }} still here with the filters cleared.
          <template #actions><button class="btn" @click="clearAll">Clear filters</button></template>
        </StateBlock>

        <div
          v-for="g in shown" :key="g.group_key" :id="g.vulnerability_id" class="group"
        >
          <div
            class="grow" :class="{ simple: !details }" role="button" tabindex="0"
            :aria-expanded="expanded === g.group_key"
            @click="expanded = expanded === g.group_key ? null : g.group_key"
            @keydown.enter.prevent="expanded = expanded === g.group_key ? null : g.group_key"
            @keydown.space.prevent="expanded = expanded === g.group_key ? null : g.group_key"
          >
            <template v-if="!details">
              <LevelChip :level="plainLevel(g)" />
              <span class="what">
                <span><UntrustedText :text="harmOf(g.cwe) ?? g.summary ?? g.vulnerability_id" /></span>
                <span v-if="harmOf(g.cwe) && g.summary" class="in"><UntrustedText :text="g.summary" /></span>
                <span class="in">in <UntrustedText :text="componentNames(g)" />
                  <span v-if="g.instance_count > 1"> · {{ g.instance_count }} places</span>
                  <strong v-if="g.malicious"> · malware</strong>
                  <strong v-else-if="g.kev"> · used in real attacks</strong></span>
              </span>
              <span class="fix">{{ plainFix(g) }}</span>
            </template>
            <template v-else>
            <span class="bandcell">
              <SeverityChip v-if="g.assessed_band" :severity="g.assessed_band" :kev="g.kev" />
              <UnassessedChip
                v-if="!g.assessed_band || g.investigated_count < g.instance_count"
                :kev="g.kev && !g.assessed_band" :score="g.cvss_score" :severity="g.severity"
                :count="g.investigated_count ? g.instance_count - g.investigated_count : undefined"
              />
            </span>
            <span class="idcell">
              <code class="cve">{{ g.vulnerability_id }}</code>
              <span v-if="g.malicious" class="tag bad strong caps">malware</span>
            </span>
            <span class="summary"><UntrustedText :text="g.summary || '—'" /></span>
            <span class="gssvc"><SsvcChip :outcome="worstSsvc(g)" compact /></span>
            <span
              class="gdue" :class="{ overdue: (dueLabel(earliestDue(g) ?? {}) ?? '').startsWith('overdue') }"
            >{{ earliestDue(g) ? dueLabel(earliestDue(g)) : '' }}</span>
            <span class="spread">
              {{ g.instance_count }} {{ g.instance_count === 1 ? 'asset' : 'assets' }}
              <template v-if="g.investigated_count">· {{ g.investigated_count }} assessed</template>
            </span>
            </template>
            <svg class="chev" :class="{ up: expanded === g.group_key }" width="12" height="12" viewBox="0 0 24 24"
                 fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"
                 stroke-linejoin="round" aria-hidden="true"><path d="M9 5.5l6.5 6.5L9 18.5" /></svg>
          </div>

          <ul v-if="expanded === g.group_key && !details" class="places">
            <li v-for="line in instanceLines(g)" :key="line.key">
              <span><code>{{ line.first.component }}</code> on {{ line.label }}</span>
              <NuxtLink :to="`/findings/${line.first.finding_id}`" class="btn">What to do</NuxtLink>
            </li>
          </ul>
          <div v-else-if="expanded === g.group_key" class="detail">
            <div class="facts">
              <span v-if="g.cvss_score">CVSS {{ g.cvss_score }}</span>
              <span v-if="g.epss_score != null">EPSS {{ (g.epss_score * 100).toFixed(1) }}%</span>
              <span v-else class="gap">EPSS not published — unrated, not harmless</span>
              <span v-if="g.kev_ransomware" class="bad">used in ransomware campaigns</span>
              <span v-if="g.epss_percentile != null">
                {{ ordinal(Math.round(g.epss_percentile * 100)) }} EPSS percentile
              </span>
              <span v-if="g.kev_due_date">CISA due {{ g.kev_due_date }}</span>
              <span v-if="g.published_at">
                published {{ new Date(g.published_at).toLocaleDateString() }}
              </span>
            </div>

            <table>
              <thead>
                <tr>
                  <th>Asset</th><th>Component</th><th>Fixed in</th><th>Assessment</th>
                  <th title="CISA SSVC outcome for this asset">SSVC</th>
                  <th title="CISA BOD 26-04 deadline, as a benchmark">Due</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="line in instanceLines(g)" :key="line.key">
                  <td>
                    <NuxtLink :to="`/findings/${line.first.finding_id}`">{{ line.label }}</NuxtLink>
                    <span class="muted"> · {{ line.first.tier }}</span>
                  </td>
                  <td><code>{{ line.first.component }}</code></td>
                  <td>
                    {{ line.first.fixed_version || '—' }}
                    <span
                      v-if="line.first.fix_channel && line.first.fix_channel !== 'standard'"
                      class="channel"
                      :title="`Delivered through ${line.first.fix_channel.toUpperCase()} — needs an entitlement`"
                    >{{ line.first.fix_channel }}</span>
                  </td>
                  <td class="assess">
                    <template v-if="line.first.investigated">
                      <SeverityChip v-if="line.first.risk_band" :severity="line.first.risk_band" />
                      <span class="muted mono tnum"> {{ line.first.risk_score }}/100</span>
                    </template>
                    <template v-else-if="line.first.triage_disposition === 'deprioritise'">
                      <span class="muted" :title="line.first.triage_reason">
                        lower priority · not assessed
                      </span>
                    </template>
                    <template v-else>
                      <span class="muted">not assessed</span>
                    </template>
                  </td>
                  <td><SsvcChip v-if="!g.malicious" :outcome="line.first.ssvc" compact /></td>
                  <td class="due" :class="{ overdue: dueLabel(line.first)?.startsWith('overdue') }"
                      :title="deadlineBasis(line.first)?.setByKev ? 'Due date set by CISA KEV' : undefined">
                    {{ dueLabel(line.first) ?? '—' }}
                    <span v-if="deadlineBasis(line.first)?.setByKev" class="tag caps">KEV date</span>
                    <span v-if="line.first.forensic_triage" class="tag bad caps"
                          title="Check for prior compromise, not only the patch">+ triage</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div v-if="cursor" class="more">
          <button class="btn" :disabled="loadingMore" @click="loadMore">
            {{ loadingMore ? 'Loading…' : 'Load more' }}
          </button>
          <span class="moremeta">
            Showing {{ shown.length.toLocaleString() }} of
            {{ (data?.matching_group_count ?? 0).toLocaleString() }}
          </span>
        </div>
      </section>
    </div>
  </div>
</template>

<style scoped>
.fixlist { list-style: none; margin: 0; padding: 0; }
.programs-card { padding: 1.1rem 1.4rem; margin-bottom: 1rem; }
.programs-head { display: flex; align-items: center; justify-content: space-between; gap: 1rem; margin-bottom: .6rem; }
.programs-head h2 { margin: 0; font-size: var(--fs-base); font-weight: 640; letter-spacing: 0; text-transform: none; color: var(--ink); }
.programs-card > .btn { margin-top: .8rem; }
.what { display: flex; flex-direction: column; gap: .1rem; min-width: 0; font-size: var(--fs-md); overflow-wrap: anywhere; }
.in { font-size: var(--fs-sm); color: var(--ink-2); }
.in strong { color: var(--crit); font-weight: 600; }
.fix { font-size: var(--fs-sm); color: var(--ink-2); text-align: right; }
.places { list-style: none; margin: 0; padding: .2rem .85rem .7rem; background: var(--plane); }
.places li { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: .5rem 0;
             font-size: var(--fs-md); overflow-wrap: anywhere; }
.places li + li { border-top: 1px solid var(--rule); }
.places .btn { flex-shrink: 0; }
.bandcell { display: flex; flex-direction: column; align-items: flex-start; gap: .25rem; min-width: 0; }
.idcell { display: flex; flex-direction: column; align-items: flex-start; gap: .15rem; min-width: 0; }
.due { white-space: nowrap; font-size: .76rem; color: var(--ink-2); }
.statstrip {
  display: flex; gap: 1.8rem; flex-wrap: wrap; align-items: flex-start;
  border: 1px solid var(--rule); border-radius: 9px; background: var(--surface);
  padding: .72rem .95rem; margin-bottom: .7rem;
}
.caveat { margin: 0 0 0 auto; max-width: 20rem; font-size: .71rem; line-height: 1.45;
          color: var(--ink-muted); }
.distribution { margin-bottom: .9rem; }
.mix {
  border: 1px solid var(--rule); border-left: 3px solid var(--rule);
  border-radius: 7px; background: var(--surface); padding: .6rem .8rem;
  font-size: .8rem; line-height: 1.5; color: var(--ink-2); margin-bottom: .8rem;
}
.mix.warn { border-left-color: var(--warn); }
.mix strong { color: var(--ink); font-weight: 600; }

.cols { display: flex; gap: 1.1rem; align-items: flex-start; }
.facets { width: 214px; flex-shrink: 0; display: flex; flex-direction: column; gap: 1rem; }
.search {
  width: 100%; font: inherit; font-size: .82rem; padding: .45rem .6rem;
  border-radius: 8px; border: 1px solid var(--line-strong);
  background: var(--surface); color: var(--ink);
}
.fgroup { display: flex; flex-direction: column; gap: 2px; }
.fgroup .lbl { padding: 0 .5rem .25rem; }
.facet {
  display: flex; align-items: center; gap: .5rem; padding: .28rem .5rem;
  border-radius: 6px; border: 0; background: transparent; cursor: pointer;
  font: inherit; font-size: .79rem; color: var(--ink-2); text-align: left; width: 100%;
}
.facet:hover { background: var(--plane); color: var(--ink); }
.facet.on { background: var(--plane); color: var(--ink); font-weight: 560; }
.box {
  width: 13px; height: 13px; border-radius: 3px; border: 1px solid var(--line-strong);
  flex-shrink: 0; display: flex; align-items: center; justify-content: center; font-size: .6rem;
}
.facet.on .box { background: var(--ink); border-color: var(--ink); color: var(--surface); }
.fname { flex-grow: 1; }
.fn { font-size: .7rem; color: var(--ink-muted); }
.denom { color: var(--ink-muted); font-weight: 400; }
.more { padding: .7rem .85rem; border-top: 1px solid var(--rule);
        display: flex; align-items: center; gap: .8rem; }
.moremeta { font-size: .74rem; color: var(--ink-muted); }
.toggle { flex-direction: row; align-items: flex-start; gap: .45rem; font-size: .76rem;
          color: var(--ink-2); padding: 0 .5rem; margin: 0; line-height: 1.4; }
.toggle input { width: auto; margin-top: .15rem; }
.subtle { color: var(--ink-muted); }
.sources .source { display: flex; justify-content: space-between; gap: .5rem;
                   padding: .18rem .5rem; font-size: .72rem; }
.sources code { font-size: .72rem; }

.results {
  flex-grow: 1; min-width: 0; border: 1px solid var(--rule); border-radius: 10px;
  background: var(--surface); overflow: hidden;
}
.resulthead {
  padding: .6rem .85rem; display: flex; align-items: center; gap: .7rem;
  border-bottom: 1px solid var(--rule);
}
.resulthead .n { font-size: .82rem; font-weight: 600; }
.resulthead .of { font-size: .76rem; color: var(--ink-muted); }
.resulthead .seg { margin-left: auto; }

.group { border-top: 1px solid var(--rule); }
.group:first-of-type { border-top: 0; }
.grow {
  display: grid; grid-template-columns: 8rem 8.6rem 1fr 4.6rem 6.4rem 9rem 1rem;
  gap: .7rem; align-items: center; padding: .55rem .85rem; cursor: pointer;
}
.group .grow.simple { grid-template: auto / 6.2rem minmax(0, 1fr) 10rem 1rem; padding-block: .75rem; }
.group .grow.simple > * { grid-area: auto; align-self: center; }
.grow:hover { background: var(--plane); }
.cve { font-size: .79rem; font-weight: 600; }
.summary { font-size: .8rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.spread { font-size: .73rem; color: var(--ink-muted); text-align: right; }
.chev { color: var(--ink-muted); transition: transform .15s ease-out; }
.chev.up { transform: rotate(90deg); }
@media (prefers-reduced-motion: reduce) { .chev { transition: none; } }
.detail { padding: .1rem .85rem 1rem; background: var(--plane); }
.facts { display: flex; gap: .9rem; flex-wrap: wrap; font-size: .74rem;
         color: var(--ink-muted); padding: .5rem 0 .6rem; }
.facts .gap { color: var(--warn-ink); }
.facts .bad { color: var(--crit); font-weight: 600; }
.assess { white-space: nowrap; }
.channel {
  font-size: .62rem; text-transform: uppercase; letter-spacing: .04em;
  border: 1px solid var(--rule); border-radius: 3px; padding: 0 .22rem;
  color: var(--warn-ink); margin-left: .25rem;
}
.bad { color: var(--crit); font-weight: 600; }
.gdue { font-size: var(--fs-xs); color: var(--ink-2); white-space: nowrap; }
.gdue.overdue, .due.overdue { color: var(--ink); font-weight: 600;
  text-decoration: underline; text-decoration-color: var(--bad); text-decoration-thickness: 2px;
  text-underline-offset: 3px; }

@media (max-width: 1180px) {
  .grow {
    grid-template-columns: 8rem 1fr auto auto;
    grid-template-areas: "band id ssvc chev" "band sum due chev";
    row-gap: .2rem;
  }
  .gssvc { grid-area: ssvc; justify-self: end; }
  .gdue { grid-area: due; justify-self: end; }
  .grow > :first-child { grid-area: band; align-self: start; }
  .idcell { grid-area: id; flex-direction: row; align-items: center; gap: .4rem; }
  .summary { grid-area: sum; white-space: normal; color: var(--ink-2); }
  .spread { display: none; }
  .chev { grid-area: chev; }
}
@media (max-width: 640px) {
  .group .grow.simple { grid-template-columns: minmax(0, 1fr) auto; row-gap: .4rem; }
  .group .grow.simple .what { grid-column: 1 / -1; order: 1; }
  .group .grow.simple .chev { display: none; }
  .resulthead { flex-wrap: wrap; }
}
@media (max-width: 1000px) {
  .cols { flex-direction: column; }
  .facets { width: 100%; flex-direction: row; flex-wrap: wrap; gap: 1.2rem; }
}
</style>
