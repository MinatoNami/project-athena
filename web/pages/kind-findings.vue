<script setup lang="ts">
useHead({ title: 'Other findings' })
const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const route = useRoute()
const kind = ref<FindingKindFilter>(findingKindFilter(route.query.kind))
const state = ref<FindingStateFilter>(findingStateFilter(route.query.state))
watch([kind, state], ([k, s]) => navigateTo({
  query: { ...route.query, kind: k === 'all' ? undefined : k, state: s === 'open' ? undefined : s },
}, { replace: true }))

const query = computed(() => {
  const q = new URLSearchParams({ state: state.value })
  if (kind.value !== 'all') q.set('kind', kind.value)
  return q.toString()
})

const { data, pending, error, refresh } = await useAsyncData(
  'kind-findings',
  () => api<any>(`kind-findings?${query.value}`),
  { watch: [query] },
)
useEvents(['assets', 'findings'], refresh)

const open = ref<string | null>(null)
const detail = ref<any>(null)
const detailError = ref(false)
async function toggle(id: string) {
  if (open.value === id) {
    open.value = null
    return
  }
  open.value = id
  detail.value = null
  detailError.value = false
  try {
    detail.value = await api<any>(`kind-findings/${encodeURIComponent(id)}`)
  } catch {
    detailError.value = true
  }
}

function openCount(k: FindingKind) {
  return Object.values<number>(data.value?.open_counts?.[k] ?? {}).reduce((a, b) => a + b, 0)
}

function ago(at: string) {
  const days = Math.floor((Date.now() - new Date(at).getTime()) / 86400000)
  return days <= 0 ? 'today' : days === 1 ? 'yesterday' : `${days} days ago`
}

function detailRows(d: Record<string, unknown>) {
  return Object.entries(d ?? {})
    .filter(([, v]) => v !== null && v !== '' && typeof v !== 'object')
    .slice(0, 20)
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">
        <h1>Other findings</h1>
        <p>
          Secrets, misconfigurations, exposures, malicious packages and AI assets: every
          finding that is not a vulnerability match, from repository scans, node collectors
          and intelligence. A kind with no open findings may simply not have been checked;
          coverage for repositories is on <NuxtLink to="/code">Secrets &amp; config</NuxtLink>.
        </p>
      </div>
    </div>

    <section class="kinds">
      <div class="head">
        <div class="tiles">
          <StatTile
            v-for="k in FINDING_KINDS" :key="k"
            :label="FINDING_KIND_LABELS[k].filter"
            :value="data ? openCount(k) : null"
            of="open"
            hint="loading"
          />
        </div>
        <div class="ctrl">
          <div class="seg">
            <button :class="{ on: kind === 'all' }" :aria-pressed="kind === 'all'" @click="kind = 'all'">All</button>
            <button
              v-for="k in FINDING_KINDS" :key="k"
              :class="{ on: kind === k }" :aria-pressed="kind === k" @click="kind = k"
            >
              {{ FINDING_KIND_LABELS[k].filter }}
            </button>
          </div>
          <div class="seg">
            <button
              v-for="s in FINDING_STATES" :key="s"
              :class="{ on: state === s }" :aria-pressed="state === s" @click="state = s"
            >
              {{ s }}
            </button>
          </div>
        </div>
      </div>

      <RowSkeleton v-if="pending && !data" :rows="3" />
      <StateBlock v-else-if="error" kind="error" title="Cannot load findings">
        The core service did not answer.
        <template #actions><button class="btn primary" @click="refresh()">Retry</button></template>
      </StateBlock>
      <StateBlock v-else-if="data && !data.findings.length" kind="never" title="Nothing to show">
        No {{ state === 'all' ? '' : state }} finding of this kind is recorded. That is
        <strong>not proof of a clean estate</strong>: it covers only what the scanners and
        collectors have completed.
      </StateBlock>

      <ul v-else-if="data" class="list">
        <li v-for="f in data.findings" :key="f.id" class="item" :class="{ closed: !f.open }">
          <button class="row" :aria-expanded="open === f.id" @click="toggle(f.id)">
            <span class="tag caps kind" :class="{ bad: isUrgentKind(f.kind) }">
              {{ findingKindTag(f.kind) }}
            </span>
            <SeverityChip :severity="f.severity" />
            <span class="meat">
              <span class="title"><UntrustedText :text="f.title" /></span>
              <code v-if="f.source.path" class="loc">
                <UntrustedText :text="`${f.source.path}${f.source.line ? `:${f.source.line}` : ''}`" />
              </code>
            </span>
            <span class="on"><UntrustedText :text="subjectLabel(f.subject)" /></span>
            <span class="when" :title="utcStamp(f.open ? f.first_seen : f.state_changed_at)">
              {{ f.open ? `since ${ago(f.first_seen)}` : `${f.state.replace('_', ' ')} ${ago(f.state_changed_at)}` }}
            </span>
          </button>
          <div v-if="open === f.id" class="body">
            <p v-if="f.subject.asset" class="inrepo">
              On <NuxtLink :to="`/assets/${f.subject.asset.id}`">{{ f.subject.asset.display_name }}</NuxtLink>
              · state {{ f.state.replace('_', ' ') }} · OCSF class {{ f.class_uid }}
            </p>
            <p v-if="detailError" class="fine">Could not load the details.</p>
            <template v-else-if="detail && detail.id === f.id">
              <template v-if="detail.guidance">
                <p class="guide">{{ detail.guidance.summary }}</p>
                <ol v-if="detail.guidance.steps?.length" class="steps">
                  <li v-for="(s, i) in detail.guidance.steps" :key="i">{{ s }}</li>
                </ol>
              </template>
              <dl v-if="detailRows(detail.detail).length" class="facts">
                <template v-for="[k, v] in detailRows(detail.detail)" :key="k">
                  <dt>{{ k.replaceAll('_', ' ') }}</dt>
                  <dd><UntrustedText :text="String(v)" /></dd>
                </template>
              </dl>
              <p v-if="detail.source.tool" class="fine">
                {{ detail.source.tool }} {{ detail.source.tool_version || '' }}
                · rule <code><UntrustedText :text="detail.source.rule_id || ''" /></code>
              </p>
              <ul v-if="detail.history.length" class="history">
                <li v-for="(h, i) in detail.history" :key="i" class="fine">
                  {{ h.action === 'FINDING_RESOLVED' ? 'Resolved' : 'Regressed' }}
                  {{ ago(h.at) }} by {{ h.actor }}
                </li>
              </ul>
            </template>
            <RowSkeleton v-else :rows="1" />
          </div>
        </li>
      </ul>
      <p v-if="data && data.total > data.findings.length" class="fine">
        Showing {{ data.findings.length }} of {{ data.total }}.
      </p>
    </section>
  </div>
</template>

<style scoped>
.kinds { display: flex; flex-direction: column; gap: .7rem; }
.head { display: flex; justify-content: space-between; gap: 1rem; align-items: flex-end; flex-wrap: wrap; }
.tiles { display: flex; gap: 1.6rem; flex-wrap: wrap; }
.ctrl { display: flex; align-items: center; gap: .6rem; flex-wrap: wrap; }
.list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: .4rem; }
.item { border: 1px solid var(--rule); border-radius: 8px; background: var(--surface); }
.item.closed { background: var(--plane); }
.item.closed .title { color: var(--ink-2); text-decoration: line-through; text-decoration-color: var(--line-strong); }
.row { width: 100%; display: flex; align-items: center; gap: .6rem; padding: .55rem .75rem;
       background: none; border: 0; color: var(--ink); text-align: left; font-weight: 400;
       border-radius: 8px; cursor: pointer; }
.row:hover { background: var(--plane); }
.kind { min-width: 4.6rem; justify-content: center; }
.meat { flex-grow: 1; min-width: 0; display: flex; flex-direction: column; gap: .1rem; }
.title { font-size: .82rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.loc { font-size: .72rem; color: var(--ink-muted); }
.on { font-size: .74rem; color: var(--ink-2); white-space: nowrap; }
.when { font-size: .7rem; color: var(--ink-muted); white-space: nowrap; }
.body { border-top: 1px solid var(--rule); padding: .6rem .8rem .7rem; background: var(--plane);
        border-radius: 0 0 8px 8px; }
.inrepo { margin: 0 0 .45rem; font-size: var(--fs-sm); color: var(--ink-2); }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: .2rem .8rem; margin: .4rem 0;
         font-size: .76rem; }
.facts dt { color: var(--ink-muted); }
.facts dd { margin: 0; overflow-wrap: anywhere; }
.history { list-style: none; margin: .4rem 0 0; padding: 0; }
.guide { margin: 0 0 .45rem; font-size: .82rem; line-height: 1.5; color: var(--ink-2); }
.steps { margin: 0 0 .5rem; padding-left: 1.1rem; font-size: .8rem; color: var(--ink-2); }
.fine { margin: .2rem 0 0; font-size: .7rem; color: var(--ink-muted); }
@media (max-width: 640px) {
  .row { flex-wrap: wrap; }
  .meat { order: 3; flex-basis: 100%; }
  .title { white-space: normal; }
}
</style>
