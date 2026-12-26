<script setup lang="ts">
useHead({ title: 'AI assets' })
const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const TYPES = [
  { key: 'all', label: 'All' },
  { key: 'mcp_server', label: 'MCP servers' },
  { key: 'agent_config', label: 'Agent configs' },
  { key: 'agent_instructions', label: 'Instructions' },
  { key: 'model', label: 'Models' },
] as const
const TYPE_TAG: Record<string, string> = {
  mcp_server: 'MCP',
  agent_config: 'Agent',
  agent_instructions: 'Prompt',
  model: 'Model',
}

const route = useRoute()
const type = ref<string>(typeof route.query.type === 'string' ? route.query.type : 'all')
watch(type, t => navigateTo({ query: { ...route.query, type: t === 'all' ? undefined : t } }, { replace: true }))
const open = ref<string | null>(null)

const { data, pending, error, refresh } = await useAsyncData(
  'ai-assets',
  () => api<any>(`ai-assets${type.value === 'all' ? '' : `?asset_type=${type.value}`}`),
  { watch: [type] },
)
useEvents(['assets'], refresh)

const inventory = computed(() => data.value?.scans?.['ai-asset'] ?? {})
const scanner = computed(() => data.value?.scans?.['ai-asset-scan'] ?? {})
const inventoried = computed(() => Object.values<number>(inventory.value).reduce((a, b) => a + b, 0))
const scannerFailing = computed(() =>
  Object.entries<number>(scanner.value).filter(([s]) => s !== 'succeeded').reduce((a, [, n]) => a + n, 0))
const flagged = computed(() => (data.value?.items ?? []).filter((i: any) => i.findings.length).length)

function rowKey(i: any) {
  return `${i.asset.id}|${i.source}|${i.config_path}|${i.asset_type}|${i.name}`
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">
        <h1>AI assets</h1>
        <p>
          MCP servers, agent configs, instruction files and models found in repository
          checkouts and in hosts' system-wide agent config directories. Secret values are
          never stored, only the names of the fields that hold them. Repository configs are
          checked with Cisco MCP Scanner's YARA rules, offline in the scanner sandbox; its
          LLM analysis is not enabled.
        </p>
      </div>
    </div>

    <div class="head">
      <div class="cov">
        <StatTile label="MCP servers" :value="data ? data.counts.mcp_server : null" hint="none found" />
        <StatTile label="Agent configs" :value="data ? data.counts.agent_config : null" hint="none found" />
        <StatTile label="With open findings" :value="data ? flagged : null" of="shown" hint="none" />
        <StatTile
          label="Repositories inventoried"
          :value="data ? inventoried : null"
          hint="not checked yet"
          :target="inventory.partial ? `${inventory.partial} partial` : undefined"
        />
      </div>
      <div class="seg">
        <button
          v-for="t in TYPES" :key="t.key"
          :class="{ on: type === t.key }" :aria-pressed="type === t.key" @click="type = t.key"
        >
          {{ t.label }}
        </button>
      </div>
    </div>

    <p v-if="scannerFailing" class="warn">
      The MCP Scanner did not finish for {{ scannerFailing }} asset(s), so those configs were
      inventoried but <strong>not scanned</strong>. Check that an image pinned by version and
      digest is set in ATHENA_MCP_SCANNER_IMAGE.
    </p>

    <RowSkeleton v-if="pending && !data" :rows="3" />
    <StateBlock v-else-if="error" kind="error" title="Cannot load AI assets">
      The core service did not answer.
      <template #actions><button class="btn primary" @click="refresh()">Retry</button></template>
    </StateBlock>
    <StateBlock v-else-if="data && !data.items.length && !inventoried" kind="never" title="Not checked yet">
      No repository has been inventoried for AI assets yet, so this is
      <strong>unknown, not clean</strong>. Inventory runs with the next repository scan.
    </StateBlock>
    <StateBlock v-else-if="data && !data.items.length" kind="empty" title="No AI assets found">
      The inventoried repositories and hosts declare no MCP servers or agent configs in the
      locations Athena searches.
    </StateBlock>

    <ul v-else-if="data" class="list">
      <li v-for="i in data.items" :key="rowKey(i)" class="item">
        <button class="row" :aria-expanded="open === rowKey(i)"
                @click="open = open === rowKey(i) ? null : rowKey(i)">
          <span class="tag caps kind" :class="{ bad: i.findings.length }">{{ TYPE_TAG[i.asset_type] }}</span>
          <SeverityChip v-if="i.findings.length" :severity="i.findings[0].severity" />
          <span class="meat">
            <span class="title"><UntrustedText :text="i.name" /></span>
            <code class="loc"><UntrustedText :text="i.config_path" /></code>
          </span>
          <span class="on">{{ i.asset.display_name }}</span>
          <span class="when">{{ i.transport || i.client }}</span>
        </button>
        <div v-if="open === rowKey(i)" class="body">
          <p class="fine">
            {{ i.source === 'host' ? 'Host' : 'Repository' }}
            <NuxtLink :to="`/assets/${i.asset.id}`">{{ i.asset.display_name }}</NuxtLink>
            · client {{ i.client }}
            <template v-if="i.config_sha256"> · sha256 <code>{{ i.config_sha256.slice(0, 12) }}</code></template>
          </p>
          <dl class="facts">
            <template v-if="i.command">
              <dt>Command</dt>
              <dd><code><UntrustedText :text="[i.command, ...i.args].join(' ')" /></code></dd>
            </template>
            <template v-if="i.url">
              <dt>URL</dt><dd><code><UntrustedText :text="i.url" /></code></dd>
            </template>
            <template v-if="i.package">
              <dt>Package</dt>
              <dd>
                <code><UntrustedText :text="i.package" /></code>
                · {{ i.package_ecosystem }} · {{ i.package_pinned ? 'pinned' : 'not pinned' }}
              </dd>
            </template>
            <template v-if="i.env_keys.length">
              <dt>Env names</dt><dd><code><UntrustedText :text="i.env_keys.join(', ')" /></code></dd>
            </template>
            <template v-if="i.detail.observed">
              <dt>Observed</dt><dd>{{ i.detail.observed }}</dd>
            </template>
          </dl>
          <ul v-if="i.findings.length" class="finds">
            <li v-for="f in i.findings" :key="f.id">
              <SeverityChip :severity="f.severity" />
              <NuxtLink :to="`/findings/${f.id}`"><UntrustedText :text="f.title" /></NuxtLink>
            </li>
          </ul>
        </div>
      </li>
    </ul>
    <p v-if="data && data.total > data.items.length" class="fine">
      Showing {{ data.items.length }} of {{ data.total }}.
    </p>
  </div>
</template>

<style scoped>
.head { display: flex; justify-content: space-between; gap: 1rem; align-items: flex-end; flex-wrap: wrap; margin-bottom: .7rem; }
.cov { display: flex; gap: 1.6rem; flex-wrap: wrap; }
.warn { font-size: var(--fs-sm); color: var(--ink-2); border-left: 3px solid var(--line-strong); padding-left: .6rem; }
.list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: .4rem; }
.item { border: 1px solid var(--rule); border-radius: 8px; background: var(--surface); }
.row { width: 100%; display: flex; align-items: center; gap: .6rem; padding: .55rem .75rem;
       background: none; border: 0; color: var(--ink); text-align: left; font-weight: 400;
       border-radius: 8px; cursor: pointer; }
.row:hover { background: var(--plane); }
.kind { min-width: 4.2rem; justify-content: center; }
.meat { flex-grow: 1; min-width: 0; display: flex; flex-direction: column; gap: .1rem; }
.title { font-size: .82rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.loc { font-size: .72rem; color: var(--ink-muted); }
.on { font-size: .74rem; color: var(--ink-2); white-space: nowrap; }
.when { font-size: .7rem; color: var(--ink-muted); white-space: nowrap; }
.body { border-top: 1px solid var(--rule); padding: .6rem .8rem .7rem; background: var(--plane);
        border-radius: 0 0 8px 8px; }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: .25rem .8rem; margin: .4rem 0; font-size: var(--fs-sm); }
.facts dt { color: var(--ink-muted); }
.facts dd { margin: 0; overflow-wrap: anywhere; }
.finds { list-style: none; margin: .4rem 0 0; padding: 0; display: flex; flex-direction: column; gap: .3rem; font-size: var(--fs-sm); }
.finds li { display: flex; gap: .5rem; align-items: center; }
@media (max-width: 640px) {
  .row { flex-wrap: wrap; }
  .meat { order: 3; flex-basis: 100%; }
}
</style>
