<script setup lang="ts">
const route = useRoute()
const router = useRouter()
const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const nodeId = String(route.params.id)
const { data: summary, refresh: refreshSummary, error: loadError } = await useAsyncData(`node-${nodeId}`, () =>
  api<any>(`nodes/${nodeId}/host-state`),
)
useHead({ title: () => summary.value?.node?.display_name || 'Node' })

const tab = ref<HostTab>(hostTab(route.query.tab))
const offset = ref(0)
const q = ref('')
const userFilter = ref('')
const active = ref('')
const category = ref('integrity')
const pendingOnly = ref(false)
const source = ref('')
const missingBuildId = ref(false)
const outcome = ref('')

function selectTab(id: string) {
  tab.value = hostTab(id)
  offset.value = 0
  q.value = ''
  userFilter.value = ''
  router.replace({ query: { ...route.query, tab: tab.value } })
}

const query = computed(() => {
  const params: Record<string, string | number | boolean> = {
    limit: HOST_PAGE_SIZE,
    offset: offset.value,
  }
  if (q.value.trim() && tab.value !== 'auth') params.q = q.value.trim()
  if (userFilter.value.trim() && (tab.value === 'processes' || tab.value === 'auth')) {
    params.user = userFilter.value.trim()
  }
  if (tab.value === 'services' && active.value) params.active = active.value
  if (tab.value === 'files') {
    params.category = category.value
    if (pendingOnly.value) params.changed = true
  }
  if (tab.value === 'binaries') {
    if (source.value) params.source = source.value
    if (missingBuildId.value) params.missing_build_id = true
  }
  if (tab.value === 'auth' && outcome.value) params.outcome = outcome.value
  return new URLSearchParams(
    Object.entries(params).map(([k, v]) => [k, String(v)]),
  ).toString()
})

const { data: view, refresh: refreshView, status } = await useAsyncData(
  `node-${nodeId}-view`,
  () => api<any>(`nodes/${nodeId}/${hostTabPath(tab.value)}?${query.value}`),
  { watch: [tab, query] },
)
const { data: fleet, refresh: refreshFleet } = await useAsyncData(`node-${nodeId}-fleet`, async () => {
  const res = await api<{ nodes: any[] }>('nodes').catch(() => null)
  return res?.nodes?.find(n => n.id === nodeId) ?? null
})
const { data: tasks, refresh: refreshTasks } = await useAsyncData(`node-${nodeId}-tasks`, async () => {
  const res = await api<{ tasks: any[] }>(`nodes/${nodeId}/tasks?limit=20`).catch(() => null)
  return res?.tasks ?? null
})
useEvents(['assets'], () => {
  refreshSummary()
  refreshView()
})
useEvents(['nodes'], () => {
  refreshSummary()
  refreshFleet()
  refreshTasks()
})

const nodeStatus = computed<string>(() => fleet.value?.status ?? summary.value?.node?.status ?? '')
const collectors = computed(() => collectorRows(fleet.value?.collection))
const isAdmin = computed(() => canAdministerNodes(me.value))
const nowMs = ref(Date.now())
onMounted(() => {
  const t = setInterval(() => { nowMs.value = Date.now() }, 30_000)
  onBeforeUnmount(() => clearInterval(t))
})

const narrowing = ref(false)
const narrowAction = useStepUpAction()
const narrowNote = ref<string | null>(null)
async function narrow() {
  narrowNote.value = null
  const ok = await narrowAction.perform('Narrowing the read scope', async () => {
    await api(`nodes/${nodeId}/user-paths`, { method: 'DELETE' })
  })
  if (ok) afterNarrow()
}
async function confirmNarrow() {
  if (await narrowAction.confirm()) afterNarrow()
}
function afterNarrow() {
  narrowing.value = false
  narrowNote.value = 'Read scope narrowed. The agent stops reading per-user files on its next task. Recorded in Activity.'
  refreshSummary()
  refreshFleet()
}
function cancelNarrow() {
  narrowing.value = false
  narrowAction.cancel()
}

function onNodeChanged() {
  refreshSummary()
  refreshFleet()
  refreshTasks()
}

const items = computed<any[]>(() => view.value?.items ?? [])
const total = computed(() => view.value?.total ?? 0)
const coverage = computed(() => collectionState(view.value?.collection))
const canAccept = computed(() => ['operator', 'admin'].includes(me.value?.role ?? ''))

function page(step: number) {
  offset.value = Math.max(0, offset.value + step * HOST_PAGE_SIZE)
}
watch([q, userFilter, active, category, pendingOnly, source, missingBuildId, outcome], () => {
  offset.value = 0
})

const accepting = ref<string | null>(null)
const reviewed = ref<ReviewedFile | null>(null)
const reason = ref('')
const password = ref('')
const totpCode = ref('')
const confirming = ref(false)
const acceptNote = ref<{ text: string; failed: boolean } | null>(null)

const tickets = reviewTickets()

function cancelAccept() {
  tickets.issue()
  accepting.value = null
  reviewed.value = null
}

type OpenChange = {
  path: string
  current?: Record<string, unknown> | null
  observed?: Record<string, unknown> | null
  accept_blocked?: string | null
}

function startAccept(change: OpenChange) {
  tickets.issue()
  accepting.value = change.path
  // The path's state now, which may differ from what the finding first recorded.
  reviewed.value = reviewedState(change.current ?? change.observed)
  reason.value = ''
  password.value = ''
  totpCode.value = ''
  confirming.value = false
  acceptNote.value = null
}

async function accept() {
  if (!accepting.value) return
  if (!reviewed.value) {
    acceptNote.value = { text: 'This change has no observation to review; reload the page.', failed: true }
    return
  }
  acceptNote.value = null
  // Fixed before any await: the form may move to another file while step-up is pending.
  const ticket = tickets.issue()
  const submitted = {
    path: accepting.value,
    reason: reason.value.trim(),
    reviewed: reviewed.value,
  }
  try {
    if (confirming.value) {
      const code = me.value?.mfa_enabled ? totpCode.value.trim() : undefined
      await stepUp(password.value, code)
      if (!tickets.live(ticket)) return
      password.value = ''
      totpCode.value = ''
      confirming.value = false
    }
    await api(`nodes/${nodeId}/files/accept`, { method: 'POST', body: submitted })
    if (tickets.live(ticket)) {
      acceptNote.value = { text: 'Accepted as the new baseline. Recorded in Activity.', failed: false }
      accepting.value = null
      reviewed.value = null
    }
    await Promise.all([refreshSummary(), refreshView()])
  } catch (e: any) {
    if (!tickets.live(ticket)) return
    if (needsStepUp(e)) {
      confirming.value = true
      acceptNote.value = { text: 'Confirm your password to accept this change.', failed: true }
      return
    }
    if (e?.statusCode === 409 || e?.status === 409) {
      accepting.value = null
      reviewed.value = null
      await Promise.all([refreshSummary(), refreshView()])
    }
    acceptNote.value = { text: e?.data?.detail || 'The change was not accepted.', failed: true }
  }
}

function when(at: string | null | undefined) {
  return at ? new Date(at).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—'
}
</script>

<template>
  <div v-if="summary" class="page">
    <nav class="crumbs">
      <NuxtLink to="/nodes">My devices</NuxtLink>
      <span>/</span>
      <span><UntrustedText :text="summary.node.display_name" /></span>
    </nav>

    <div class="page-head">
      <div class="page-title">
        <h1><UntrustedText :text="summary.node.display_name" /></h1>
        <p>
          <UntrustedText :text="[summary.node.platform, summary.node.arch].filter(Boolean).join(' / ') || 'platform unknown'" />
          · agent <UntrustedText :text="summary.node.agent_version || 'unknown'" />
          · last seen {{ when(summary.node.last_seen_at) }}
          · <strong :class="statusTone(nodeStatus) || 'quiet'">{{ statusLabel(nodeStatus) }}</strong>
          <template v-if="fleet?.agent_version_behind"> · <span class="tag warn">agent behind</span></template>
        </p>
      </div>
      <div class="actions">
        <NodeActions :node-id="nodeId" :display-name="summary.node.display_name"
                     :revoked="nodeStatus === 'revoked'" @changed="onNodeChanged" />
        <NuxtLink v-if="summary.node.asset_id" :to="`/assets/${summary.node.asset_id}`" class="btn">
          Asset
        </NuxtLink>
      </div>
    </div>

    <section class="scope" aria-label="Read scope">
      <template v-if="summary.node.user_paths?.length">
        Opted in to read {{ summary.node.user_paths.length }} per-user
        {{ summary.node.user_paths.length === 1 ? 'file' : 'files' }}, recorded at enrolment:
        <template v-for="(path, i) in summary.node.user_paths" :key="path">
          <code><UntrustedText :text="path" /></code><template v-if="i < summary.node.user_paths.length - 1">, </template>
        </template>
        <button v-if="isAdmin && !narrowing && nodeStatus !== 'revoked'" class="btn small" @click="narrowing = true">Stop reading these</button>
      </template>
      <template v-else>
        <span>
          Read scope: system paths only. No per-user files are opted in; widening it means enrolling
          the host again with a new token and <code>--user-path</code>.
        </span>
      </template>
      <div v-if="narrowing" class="narrow">
        <p class="muted small">
          Core stops asking for these files and forgets the list. Reading them again means enrolling
          the host again with a new token and <code>--user-path</code>.
        </p>
        <div v-if="!narrowAction.confirming.value" class="narrowacts">
          <button class="btn small primary" :disabled="narrowAction.busy.value" @click="narrow">Narrow read scope</button>
          <button class="btn small" @click="cancelNarrow">Cancel</button>
        </div>
        <StepUpPrompt
          v-else v-model:password="narrowAction.password.value" v-model:totp-code="narrowAction.totpCode.value"
          :busy="narrowAction.busy.value" :mfa-enabled="!!me?.mfa_enabled" action="narrow this node's read scope"
          @confirm="confirmNarrow" @cancel="cancelNarrow"
        />
      </div>
      <p v-if="narrowAction.failed.value" class="err small" role="alert">{{ narrowAction.failed.value }}</p>
      <p v-if="narrowNote" class="note small" role="status">{{ narrowNote }}</p>
    </section>

    <div class="fleetpanels">
      <section class="card panel" aria-labelledby="collectors-title">
        <h2 id="collectors-title">Collectors
          <span v-if="fleet?.collection" class="muted small">{{ collectorsLabel(fleet.collection) }} fresh</span>
        </h2>
        <p v-if="!fleet" class="muted small">Collection health could not be loaded.</p>
        <p v-else-if="!fleet.collection" class="muted small">Not tracked for a revoked node.</p>
        <table v-else-if="collectors.length">
          <thead><tr><th>collector</th><th>outcome</th><th>last completed</th><th>detail</th></tr></thead>
          <tbody>
            <tr v-for="c in collectors" :key="c.capability">
              <td class="mono"><UntrustedText :text="c.capability" /></td>
              <td><span :class="collectorStateTone(c.state) || 'quiet'">{{ collectorStateLabel(c.state) }}</span></td>
              <td class="muted" :title="c.completed_at || ''">{{ relativeAge(c.completed_at, nowMs) }}</td>
              <td class="mono small"><UntrustedText :text="c.error || ''" /></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="muted small">The node has not declared any collectors.</p>
      </section>

      <section class="card panel" aria-labelledby="tasks-title">
        <h2 id="tasks-title">Recent tasks</h2>
        <p v-if="tasks === null" class="muted small">Task history could not be loaded.</p>
        <table v-else-if="tasks?.length">
          <thead><tr><th>task</th><th>state</th><th>issued</th><th>completed</th><th>error</th></tr></thead>
          <tbody>
            <tr v-for="t in tasks" :key="t.id">
              <td class="mono"><UntrustedText :text="t.capability" /></td>
              <td><span :class="taskStateTone(t.state) || 'quiet'">{{ taskStateLabel(t.state) }}</span></td>
              <td class="muted" :title="t.issued_at || ''">{{ relativeAge(t.issued_at, nowMs) }}</td>
              <td class="muted" :title="t.completed_at || ''">{{ t.completed_at ? relativeAge(t.completed_at, nowMs) : '—' }}</td>
              <td class="mono small"><UntrustedText :text="t.error || ''" /></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="muted small">No task has been issued to this node yet.</p>
      </section>
    </div>

    <div class="tiles">
      <StatTile label="Processes" :value="summary.collections.processes ? summary.counts.processes : null" hint="never collected" />
      <StatTile label="Services" :value="summary.collections.services ? summary.counts.services : null" hint="never collected" />
      <StatTile label="Binaries" :value="summary.collections.binaries ? summary.counts.binaries : null" hint="never collected" />
      <StatTile
        label="Unreviewed file changes"
        :value="summary.collections.files ? summary.open_integrity_changes : null"
        :status="summary.open_integrity_changes ? 'warn' : null"
        hint="no watched paths collected"
      />
    </div>

    <div class="tabs" role="tablist" aria-label="Host state">
      <button
        v-for="t in HOST_TABS" :id="`host-tab-${t.id}`" :key="t.id" class="tab" :class="{ on: tab === t.id }"
        role="tab" :aria-selected="tab === t.id" aria-controls="host-panel"
        :tabindex="tab === t.id ? 0 : -1"
        @click="selectTab(t.id)"
        @keydown="tabKeydown($event, HOST_TAB_IDS, tab, selectTab)"
      >{{ t.label }}</button>
    </div>

    <div id="host-panel" class="card" role="tabpanel" :aria-labelledby="`host-tab-${tab}`">
      <div class="filters">
        <input v-if="tab !== 'auth'" v-model.lazy="q" type="search" maxlength="256"
               :placeholder="tab === 'processes' ? 'Command contains…' : tab === 'services' ? 'Name contains…' : 'Path contains…'"
               aria-label="Filter">
        <input v-if="tab === 'processes' || tab === 'auth'" v-model.lazy="userFilter" type="search"
               maxlength="256" placeholder="User" aria-label="User">
        <select v-if="tab === 'services'" v-model="active" aria-label="State">
          <option value="">Any state</option>
          <option value="active">Active</option>
          <option value="inactive">Inactive</option>
          <option value="failed">Failed</option>
        </select>
        <template v-if="tab === 'files'">
          <select v-model="category" aria-label="Kind of file">
            <option value="integrity">Watched paths</option>
            <option value="pth">Python .pth files</option>
            <option value="agent_config">Agent and MCP configs</option>
          </select>
          <label class="check"><input v-model="pendingOnly" type="checkbox"> Changed only</label>
        </template>
        <template v-if="tab === 'binaries'">
          <select v-model="source" aria-label="Source">
            <option value="">Any source</option>
            <option value="package">Package-owned</option>
            <option value="process">Running process</option>
          </select>
          <label class="check"><input v-model="missingBuildId" type="checkbox"> No build ID</label>
        </template>
        <select v-if="tab === 'auth'" v-model="outcome" aria-label="Outcome">
          <option value="">Any outcome</option>
          <option value="failed">Failed</option>
          <option value="invalid_user">Unknown user</option>
          <option value="accepted">Accepted</option>
          <option value="sudo">sudo</option>
          <option value="session">Session</option>
          <option value="other">Other</option>
        </select>
      </div>

      <p class="coverage" :class="coverage.state">{{ coverage.text }}</p>
      <p v-if="view?.collection?.error" class="muted small">
        <UntrustedText :text="view.collection.error" />
      </p>

      <template v-if="tab === 'files' && category === 'integrity'">
        <p v-if="acceptNote" :class="acceptNote.failed ? 'err' : 'note'">{{ acceptNote.text }}</p>
        <div v-if="view?.open_changes?.length" class="changes">
          <span class="lbl">Changes waiting for review</span>
          <div v-for="c in view.open_changes" :key="c.finding_id" class="change">
            <div class="changeline">
              <span class="sev" :class="c.severity">{{ c.severity }}</span>
              <strong>{{ changeLabel(c.change) }}</strong>
              <code><UntrustedText :text="c.path" /></code>
              <span v-if="c.fields?.length" class="muted">{{ changedFields(c.fields) }}</span>
              <NuxtLink :to="`/findings/${c.finding_id}`" class="muted">finding</NuxtLink>
              <button v-if="canAccept && accepting !== c.path && !c.accept_blocked" class="btn small" @click="startAccept(c)">
                Accept as baseline
              </button>
            </div>
            <p v-if="canAccept && c.accept_blocked" class="muted small">
              Cannot be accepted: the last collection could not hash this file
              (<UntrustedText :text="c.accept_blocked" />), so there is no content to review.
            </p>
            <form v-if="accepting === c.path" class="accept" @submit.prevent="accept">
              <p v-if="reviewed" class="muted reviewing">
                Reviewing:
                <template v-if="reviewed.file_type === 'missing'">the file is gone</template>
                <template v-else>
                  {{ reviewed.file_type }}
                  <code>{{ shortHash(reviewed.sha256) }}</code>
                  mode {{ fileMode(reviewed.mode) }} · uid {{ reviewed.uid ?? '—' }} · gid {{ reviewed.gid ?? '—' }}
                </template>
              </p>
              <label>Why is this change expected?
                <input v-model="reason" required minlength="3" maxlength="500" type="text">
              </label>
              <template v-if="confirming">
                <label>Password <input v-model="password" type="password" autocomplete="current-password"></label>
                <label v-if="me?.mfa_enabled">Authenticator code
                  <input v-model="totpCode" inputmode="numeric" autocomplete="one-time-code">
                </label>
              </template>
              <button class="btn primary small" type="submit" :disabled="reason.trim().length < 3 || !!c.accept_blocked">Accept</button>
              <button class="btn small" type="button" @click="cancelAccept">Cancel</button>
            </form>
          </div>
        </div>
      </template>

      <table v-if="tab === 'processes'">
        <thead><tr><th>pid</th><th>user</th><th>command</th></tr></thead>
        <tbody>
          <tr v-for="p in items" :key="p.pid">
            <td class="mono">{{ p.pid }}</td>
            <td><UntrustedText :text="p.user" /></td>
            <td class="mono"><UntrustedText :text="p.command" /></td>
          </tr>
        </tbody>
      </table>

      <table v-else-if="tab === 'services'">
        <thead><tr><th>service</th><th>state</th><th>sub-state</th></tr></thead>
        <tbody>
          <tr v-for="s in items" :key="s.name">
            <td class="mono"><UntrustedText :text="s.name" /></td>
            <td><UntrustedText :text="s.active" /></td>
            <td class="muted"><UntrustedText :text="s.sub || '—'" /></td>
          </tr>
        </tbody>
      </table>

      <table v-else-if="tab === 'files'">
        <thead>
          <tr><th>path</th><th>type</th><th>sha-256</th><th>mode</th><th>owner</th><th>last changed</th></tr>
        </thead>
        <tbody>
          <tr v-for="f in items" :key="f.path" :class="{ pending: f.pending_change }">
            <td class="mono"><UntrustedText :text="f.path" /></td>
            <td>{{ f.file_type }}</td>
            <td class="mono" :title="f.sha256 || ''">{{ shortHash(f.sha256) }}</td>
            <td class="mono">{{ fileMode(f.mode) }}</td>
            <td class="mono">{{ f.uid ?? '—' }}:{{ f.gid ?? '—' }}</td>
            <td class="muted">{{ when(f.changed_at) }}</td>
          </tr>
        </tbody>
      </table>

      <table v-else-if="tab === 'binaries'">
        <thead><tr><th>path</th><th>build id</th><th>package</th><th>source</th></tr></thead>
        <tbody>
          <tr v-for="b in items" :key="b.path">
            <td class="mono"><UntrustedText :text="b.path" /></td>
            <td class="mono"><UntrustedText :text="b.build_id || '—'" /></td>
            <td><UntrustedText :text="b.package || '—'" /></td>
            <td class="muted">{{ b.source }}</td>
          </tr>
        </tbody>
      </table>

      <table v-else>
        <thead><tr><th>when</th><th>outcome</th><th>user</th><th>from</th><th>message</th></tr></thead>
        <tbody>
          <tr v-for="e in items" :key="e.event_key">
            <td class="muted">{{ when(e.occurred_at) }}</td>
            <td>{{ e.outcome }}</td>
            <td><UntrustedText :text="e.user || '—'" /></td>
            <td class="mono"><UntrustedText :text="e.remote || '—'" /></td>
            <td class="mono"><UntrustedText :text="e.message" /></td>
          </tr>
        </tbody>
      </table>

      <p v-if="status !== 'pending' && !items.length" class="muted">
        {{ coverage.state === 'covered' ? 'Nothing matches.' : 'Nothing stored yet; that is not the same as nothing there.' }}
      </p>

      <div class="pager">
        <span class="muted">{{ pageLabel(offset, items.length, total) }}</span>
        <button class="btn small" :disabled="offset === 0" @click="page(-1)">Previous</button>
        <button class="btn small" :disabled="offset + items.length >= total" @click="page(1)">Next</button>
      </div>
    </div>
  </div>
  <div v-else class="page">
    <StateBlock kind="error" :title="loadError?.statusCode === 404 ? 'This node was not found' : 'This node could not be loaded'">
      {{ loadError?.statusCode === 404
        ? 'It may have been removed, or the link is wrong.'
        : 'Athena did not answer, so this says nothing about its state.' }}
      <template #actions>
        <button v-if="loadError?.statusCode !== 404" class="btn primary" @click="refreshSummary()">Retry</button>
        <NuxtLink to="/nodes" class="btn">All nodes</NuxtLink>
      </template>
    </StateBlock>
  </div>
</template>

<style scoped>
.crumbs { display: flex; align-items: center; gap: .4rem; font-size: .76rem;
          color: var(--ink-muted); margin-bottom: .75rem; }
.crumbs a { color: var(--ink-muted); }
.tiles { display: flex; flex-wrap: wrap; gap: 1.6rem; padding: .8rem .95rem;
         border: 1px solid var(--rule); border-radius: 9px; background: var(--surface);
         margin-bottom: 1rem; }
.card { margin: 0; padding: .7rem .85rem .75rem; }
.filters { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; margin-bottom: .5rem; }
.check { display: flex; align-items: center; gap: .3rem; font-size: .78rem; }
.coverage { font-size: .76rem; margin: .2rem 0 .6rem; }
.coverage.covered { color: var(--good-ink); }
.coverage.partial, .coverage.never { color: var(--warn-ink); }
.coverage.failed { color: var(--crit); }
.small { font-size: .72rem; }
.changes { border: 1px solid var(--rule); border-radius: 7px; padding: .5rem .6rem;
           margin-bottom: .8rem; }
.change { padding: .35rem 0; border-top: 1px solid var(--rule); }
.change:first-of-type { border-top: 0; }
.changeline { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; font-size: .8rem; }
.sev { font-size: .68rem; font-weight: 600; text-transform: uppercase; }
.sev.high, .sev.critical { color: var(--crit); }
.sev.medium { color: var(--warn-ink); }
.accept { display: flex; flex-wrap: wrap; gap: .5rem; align-items: end; margin-top: .4rem;
          font-size: .78rem; }
.accept label { display: flex; flex-direction: column; gap: .2rem; }
tr.pending td { background: var(--plane); }
td.mono { word-break: break-all; }
.pager { display: flex; gap: .5rem; align-items: center; justify-content: flex-end;
         margin-top: .6rem; font-size: .76rem; }
.warn { color: var(--warn-ink); }
.bad { color: var(--crit); }
.scope { font-size: .76rem; color: var(--ink-2); margin: 0 0 .8rem; display: flex; flex-wrap: wrap;
         align-items: center; gap: .35rem; }
.scope .btn.small, .narrowacts .btn.small { font-size: .72rem; padding: .15rem .45rem; }
.narrow { flex-basis: 100%; display: flex; flex-direction: column; gap: .4rem; max-width: 34rem; }
.narrowacts { display: flex; gap: .4rem; }
.note { color: var(--good-ink); margin: 0; flex-basis: 100%; }
.err { color: var(--crit); margin: 0; flex-basis: 100%; }
.quiet { color: var(--ink-muted); }
.good { color: var(--good-ink); }
.fleetpanels { display: grid; grid-template-columns: repeat(auto-fit, minmax(26rem, 1fr)); gap: 1rem;
               margin-bottom: 1rem; }
.panel { margin: 0; padding: .7rem .85rem .75rem; min-width: 0; }
.panel h2 { margin: 0 0 .5rem; font-size: .9rem; font-weight: 620; display: flex; gap: .5rem;
            align-items: baseline; }
</style>
