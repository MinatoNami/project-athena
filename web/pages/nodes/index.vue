<script setup lang="ts">
import type { FleetFilters, NodeStatus } from '~/utils/fleet'

useHead({ title: 'My devices' })
const details = useDetails()
const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const route = useRoute()
const router = useRouter()
const filters = computed(() => parseFleetQuery(route.query))

const { data, refresh, status: loadState, error } = await useAsyncData(
  'nodes-list',
  () => api<any>(fleetApiPath(filters.value)),
  { watch: [filters] },
)
useEvents(['nodes', 'assets'], refresh)

const nodes = computed<any[]>(() => data.value?.nodes ?? [])
const summary = computed(() => parseSummary(data.value?.summary))
const platforms = computed<string[]>(() => data.value?.platforms ?? [])
const thresholds = computed(() => data.value?.thresholds ?? null)
const newest = computed<string | null>(() => data.value?.newest_agent_version ?? null)
const filtered = computed(() => !!(filters.value.status || filters.value.platform || filters.value.q))

const search = ref(filters.value.q)
watch(() => filters.value.q, (q) => { search.value = q })

function setFilter(patch: Partial<FleetFilters>) {
  router.replace({ query: fleetRouteQuery({ ...filters.value, ...patch }) })
}

const tiles = computed(() => {
  const s = summary.value
  const of = s ? `of ${s.total}` : undefined
  return [
    { status: 'reporting', label: 'Reporting', value: s?.reporting ?? null, tone: 'good' as const },
    { status: 'late', label: 'Late', value: s?.late ?? null, tone: s?.late ? 'warn' as const : null },
    { status: 'offline', label: 'Offline', value: s?.offline ?? null, tone: s?.offline ? 'bad' as const : null },
    { status: 'never_reported', label: 'Never reported', value: s?.never_reported ?? null,
      tone: s?.never_reported ? 'bad' as const : null },
    { status: 'revoked', label: 'Revoked', value: s?.revoked ?? null, tone: null },
  ].map(t => ({ ...t, of }))
})

const isAdmin = computed(() => canAdministerNodes(me.value))
const adding = ref(false)

function minutes(seconds: number | undefined) {
  if (!seconds) return '—'
  return seconds < 120 ? `${seconds}s` : `${Math.round(seconds / 60)} min`
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">
        <h1>My devices</h1>
        <p>
          {{ details
            ? 'Hosts running the read-only Athena agent. Each one reports its processes, services, watched files, binaries and sign-in events.'
            : 'Computers Athena watches. The helper on each one only reads, and changes nothing.' }}
        </p>
      </div>
      <div class="actions">
        <DetailsToggle />
        <button v-if="isAdmin" class="btn primary" @click="adding = true">Add a device</button>
      </div>
    </div>

    <nav v-if="details || (summary?.total ?? 0) > 5" class="tiles" aria-label="Device summary">
      <NuxtLink
        v-for="t in tiles" :key="t.status" class="tilelink"
        :class="{ on: filters.status === t.status }"
        :to="{ query: fleetRouteQuery({ ...filters, status: filters.status === t.status ? '' : t.status as NodeStatus }) }"
        :aria-current="filters.status === t.status ? 'true' : undefined"
      >
        <StatTile :label="t.label" :value="t.value" :of="t.of" :status="t.tone" hint="not loaded" />
      </NuxtLink>
    </nav>

    <div class="card">
      <form v-if="details || filtered || (summary?.total ?? 0) > 5" class="filters" role="search" @submit.prevent="setFilter({ q: search })">
        <select :value="filters.status" aria-label="Status"
                @change="setFilter({ status: ($event.target as HTMLSelectElement).value as NodeStatus | '' })">
          <option value="">Any status</option>
          <option v-for="s in NODE_STATUSES" :key="s" :value="s">{{ statusLabel(s) }}</option>
        </select>
        <select :value="filters.platform" aria-label="Platform"
                @change="setFilter({ platform: ($event.target as HTMLSelectElement).value })">
          <option value="">Any platform</option>
          <option v-for="p in platforms" :key="p" :value="p">{{ p }}</option>
        </select>
        <input v-model="search" type="search" maxlength="255" placeholder="Name contains…"
               aria-label="Search by name" @change="setFilter({ q: search })">
        <button v-if="filtered" class="btn small" type="button" @click="router.replace({ query: {} })">
          Clear filters
        </button>
        <span v-if="thresholds" class="muted small thresholds">
          Late after {{ minutes(thresholds.late_after_seconds) }} without a poll, offline after
          {{ minutes(thresholds.offline_after_seconds) }}.
        </span>
      </form>

      <p v-if="error" class="err" role="alert">Your devices could not be loaded.</p>

      <div class="tablewrap">
      <table>
        <thead>
          <tr>
            <th>device</th>
            <template v-if="details"><th>tier</th><th>platform</th><th>agent</th></template>
            <th>last seen</th>
            <th v-if="details">collectors</th><th>problems</th><th>status</th><th><span class="sr-only">actions</span></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="n in nodes" :key="n.id" :class="{ revoked: n.status === 'revoked' }">
            <td><NuxtLink :to="`/nodes/${n.id}`"><UntrustedText :text="n.display_name" /></NuxtLink></td>
            <template v-if="details">
            <td class="muted">{{ n.tier === 'unknown' || !n.tier ? 'unset' : n.tier }}</td>
            <td class="muted"><UntrustedText :text="[n.platform, n.arch].filter(Boolean).join(' / ') || '—'" /></td>
            <td class="mono">
              <UntrustedText :text="n.agent_version || '—'" />
              <span v-if="n.agent_version_behind" class="tag warn chip"
                    :title="newest ? `Newest enrolled agent is ${newest}` : 'An enrolled node runs a newer agent'">behind</span>
            </td>
            </template>
            <td>
              <span v-if="n.status === 'never_reported'" class="never">never</span>
              <span v-else-if="!n.last_seen_at" class="muted">—</span>
              <FreshnessIndicator v-else :at="n.last_seen_at" :stale="n.status === 'late' || n.status === 'offline'" />
            </td>
            <td v-if="details">
              <span v-if="!n.collection" class="muted">—</span>
              <span v-else :class="collectorsTone(n.collection) || undefined"
                    :title="collectorProblems(n.collection).join(', ') || 'All collectors fresh'">
                <span class="mono tnum">{{ collectorsLabel(n.collection) }}</span>
                <span v-if="n.collection.failing.length" class="failing">
                  · <UntrustedText :text="n.collection.failing.join(', ')" /> failing
                </span>
              </span>
            </td>
            <td>
              <span v-if="!findingBands(n.open_findings).length" class="muted">{{ noFindingsText(n) }}</span>
              <NuxtLink v-else-if="!details" :to="n.asset_id ? `/assets/${n.asset_id}` : `/nodes/${n.id}`">
                {{ plural(findingBands(n.open_findings).reduce((a, b) => a + b.count, 0), 'problem') }}
              </NuxtLink>
              <span v-else class="bands">
                <NuxtLink v-for="b in findingBands(n.open_findings)" :key="b.severity"
                          :to="n.asset_id ? `/assets/${n.asset_id}` : `/nodes/${n.id}`" class="band">
                  <span v-if="b.severity === 'unknown'" class="tag unknown">not assessed</span>
                  <SeverityChip v-else :severity="b.severity" /><span class="mono tnum">{{ b.count }}</span>
                </NuxtLink>
              </span>
            </td>
            <td>
              <span class="status" :class="statusTone(n.status) || 'quiet'">{{ details ? statusLabel(n.status) : deviceStatus(n.status) }}</span>
            </td>
            <td class="rowacts">
              <NodeActions :node-id="n.id" :display-name="n.display_name" :revoked="n.status === 'revoked'"
                           compact @changed="refresh" />
            </td>
          </tr>
          <tr v-if="!nodes.length && loadState !== 'pending'">
            <td :colspan="details ? 9 : 5" class="muted">
              {{ filtered ? 'No device matches these filters.' : 'No device is connected yet.' }}
            </td>
          </tr>
        </tbody>
      </table>
      </div>
    </div>

    <AddNodeDialog v-if="adding" @close="adding = false; refresh()" />
  </div>
</template>

<style scoped>
.tiles { display: flex; flex-wrap: wrap; gap: .5rem; padding: .5rem; border: 1px solid var(--rule);
         border-radius: 9px; background: var(--surface); margin-bottom: 1rem; }
.tilelink { padding: .35rem .6rem; border-radius: 7px; color: inherit; text-decoration: none;
            border: 1px solid transparent; min-width: 8rem; }
.tilelink:hover { background: var(--plane); }
.tilelink.on { border-color: var(--ink-muted); background: var(--plane); }
.card { margin: 0; padding: .7rem .85rem .75rem; }
.filters { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; margin-bottom: .6rem; }
.filters input[type="search"] { width: 16rem; flex: 0 1 16rem; }
.thresholds { margin-left: auto; }
.filters select { font: inherit; font-size: .82rem; padding: .42rem .6rem; background: var(--plane);
                  color: var(--ink); border: 1px solid var(--line-strong); border-radius: var(--r-md); }
.filters input[type="search"] { font-size: .82rem; padding: .42rem .6rem; }
.tablewrap { overflow-x: auto; }
.small { font-size: .72rem; }
.btn.small { font-size: .72rem; padding: .2rem .5rem; }
.chip { margin-left: .35rem; font-size: .64rem; }
.status { font-size: .72rem; font-weight: 600; white-space: nowrap; }
.good { color: var(--good-ink); }
.warn { color: var(--warn-ink); }
.bad { color: var(--crit); }
.quiet { color: var(--ink-muted); }
.never { color: var(--crit); font-size: .78rem; font-weight: 600; }
.failing { font-size: .74rem; }
.bands { display: inline-flex; flex-wrap: wrap; gap: .3rem; }
.band { display: inline-flex; align-items: center; gap: .2rem; text-decoration: none; color: var(--ink-2);
        font-size: .74rem; }
.rowacts { text-align: right; white-space: nowrap; }
tr.revoked td { color: var(--ink-muted); }
.err { color: var(--crit); font-size: .8rem; }
</style>
