<script setup lang="ts">
import {
  CHANGE_STATES,
  changeStateLabel,
  changesQuery,
  healthWindowLabel,
  pageCount,
  rollbackBlocker,
  rollbackReasonReady,
  verificationLabel,
  type ChangePage,
  type ChangeRecord,
} from '~/utils/changes'

useHead({ title: 'Fixes already made' })
const details = useDetails()

const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const stateFilter = ref('')
const page = ref(0)
watch(stateFilter, () => {
  page.value = 0
})

const { data: listing, pending, error, refresh } = await useAsyncData(
  'change-records',
  () => api<ChangePage>('change-records', { query: changesQuery(page.value, stateFilter.value) }),
  { watch: [stateFilter, page] },
)

const pages = computed(() => pageCount(listing.value?.total ?? 0))
const selectedId = ref<string | null>(null)
const selected = ref<ChangeRecord | null>(null)
const busy = ref(false)
const failed = ref<string | null>(null)
const notice = ref<string | null>(null)
const reason = ref('')
const confirmingIdentity = ref(false)
const stepUpPassword = ref('')
const totpCode = ref('')
const pendingAction = ref<{ label: string; run: () => Promise<void> } | null>(null)
const now = ref(Date.now())

const blocker = computed(() => (selected.value ? rollbackBlocker(me.value, selected.value, now.value) : null))
const mayRequest = computed(() => me.value?.role === 'approver' || me.value?.role === 'admin')

async function open(id: string) {
  selectedId.value = id
  failed.value = null
  notice.value = null
  reason.value = ''
  now.value = Date.now()
  try {
    selected.value = await api<ChangeRecord>(`change-records/${id}`)
  } catch (e: any) {
    selected.value = null
    failed.value = errorDetail(e, 'The change record did not load.')
  }
}

async function perform(label: string, run: () => Promise<void>) {
  busy.value = true
  failed.value = null
  notice.value = null
  try {
    await run()
    pendingAction.value = null
    await refresh()
    if (selectedId.value) await open(selectedId.value)
  } catch (e: any) {
    if (isStepUpRequired(e)) {
      pendingAction.value = { label, run }
      confirmingIdentity.value = true
      return
    }
    failed.value = errorDetail(e, `${label} did not complete.`)
  } finally {
    busy.value = false
  }
}

async function confirmIdentity() {
  const action = pendingAction.value
  if (!action) return
  busy.value = true
  failed.value = null
  try {
    await stepUp(stepUpPassword.value, totpCode.value.trim())
  } catch (e: any) {
    failed.value = errorDetail(e, 'Re-authentication failed.')
    busy.value = false
    return
  } finally {
    stepUpPassword.value = ''
    totpCode.value = ''
  }
  confirmingIdentity.value = false
  busy.value = false
  await perform(action.label, action.run)
}

function cancelIdentity() {
  confirmingIdentity.value = false
  pendingAction.value = null
  stepUpPassword.value = ''
  totpCode.value = ''
}

function requestRollback(change: ChangeRecord) {
  const text = reason.value.trim()
  return perform('Request rollback', async () => {
    await api(`change-records/${change.id}/rollback`, { method: 'POST', body: { reason: text } })
    reason.value = ''
    notice.value = 'Rollback requested. The executor carries it out on its next watch pass.'
  })
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">
        <h1>Fixes</h1>
        <p>
          {{ details
            ? 'Every change Athena has been asked to make, how far it got, whether its health window is still open, and what the rescan after it found.'
            : 'Changes Athena was asked to make, and whether each one worked.' }}
        </p>
      </div>
      <div class="actions">
        <DetailsToggle />
        <select v-model="stateFilter" aria-label="Show changes">
          <option value="">All states</option>
          <option v-for="s in CHANGE_STATES" :key="s" :value="s">{{ changeStateLabel(s) }}</option>
        </select>
        <button class="btn" :disabled="pending" @click="refresh()">Refresh</button>
      </div>
    </div>

    <FixTabs />

    <section v-if="confirmingIdentity" class="card panel stepup" role="group" aria-labelledby="stepup-title">
      <h2 id="stepup-title">Confirm it is you</h2>
      <p class="lead">{{ pendingAction?.label }} needs a fresh sign-in confirmation.</p>
      <label class="field">
        <span class="lbl">Password</span>
        <input v-model="stepUpPassword" type="password" autocomplete="current-password" />
      </label>
      <label v-if="me?.mfa_enabled" class="field">
        <span class="lbl">Authenticator code</span>
        <input v-model="totpCode" class="mono" inputmode="numeric" autocomplete="one-time-code" maxlength="6" />
      </label>
      <div class="acts">
        <button class="btn" @click="cancelIdentity">Cancel</button>
        <button class="btn primary" :disabled="busy || !stepUpReady(stepUpPassword, totpCode, !!me?.mfa_enabled)"
                @click="confirmIdentity">Confirm and continue</button>
      </div>
    </section>

    <p v-if="failed" class="failed" role="alert">{{ failed }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>

    <StateBlock v-if="error" kind="error" title="Cannot read the change records">
      {{ errorDetail(error, 'The list did not load.') }}
      <template #actions><button class="btn primary" @click="refresh()">Retry</button></template>
    </StateBlock>

    <div v-else class="split">
      <section class="card">
        <p v-if="!listing?.change_records.length" class="lead pad">{{ stateFilter ? 'No change is in that state.' : 'Athena has not made any changes.' }}</p>
        <table v-else class="rows">
          <thead>
            <tr>
              <th scope="col">Target</th>
              <th scope="col">Action</th>
              <th scope="col">State</th>
              <th scope="col">Verification</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in listing.change_records" :key="c.id" :class="{ on: c.id === selectedId }"
                @click="open(c.id)">
              <td class="wrap mono">
                <button class="rowbtn" :aria-pressed="c.id === selectedId" @click.stop="open(c.id)">
                  <UntrustedText :text="c.target" />
                </button>
              </td>
              <td class="mono">{{ c.action }}</td>
              <td>{{ changeStateLabel(c.state) }}<span v-if="c.health_state === 'watching'"> · watching</span></td>
              <td>{{ verificationLabel(c.verifications) }}</td>
            </tr>
          </tbody>
        </table>
        <nav v-if="pages > 1" class="pager" aria-label="Change record pages">
          <button class="btn" :disabled="pending || page === 0" @click="page--">Previous</button>
          <span>Page {{ page + 1 }} of {{ pages }}</span>
          <button class="btn" :disabled="pending || page + 1 >= pages" @click="page++">Next</button>
        </nav>
      </section>

      <section v-if="selected" class="card panel detail" aria-labelledby="change-title">
        <h2 id="change-title" class="mono wrap"><UntrustedText :text="selected.target" /></h2>
        <dl class="facts">
          <dt>Action</dt><dd class="mono">{{ selected.action }}</dd>
          <dt>State</dt><dd>{{ changeStateLabel(selected.state) }}</dd>
          <dt>Health window</dt><dd>{{ healthWindowLabel(selected, now) }}</dd>
          <dt>Created</dt><dd>{{ new Date(selected.created_at).toLocaleString() }}</dd>
          <dt>Dry-run digest</dt><dd class="mono wrap">{{ selected.dry_run_digest }}</dd>
          <template v-if="selected.claimed_by_grant">
            <dt>Grant</dt><dd class="mono wrap">{{ selected.claimed_by_grant }}</dd>
          </template>
          <template v-if="selected.finding_id">
            <dt>Finding</dt>
            <dd><NuxtLink :to="`/findings/${selected.finding_id}`" class="mono">{{ selected.finding_id }}</NuxtLink>
              (advisory revision {{ selected.advisory_revision }})</dd>
          </template>
          <template v-if="selected.rollback_requested_at">
            <dt>Rollback requested</dt>
            <dd>{{ new Date(selected.rollback_requested_at).toLocaleString() }} by
              <span class="mono">{{ selected.rollback_requested_by }}</span></dd>
            <dt>Reason</dt><dd class="wrap"><UntrustedText :text="selected.rollback_reason ?? ''" /></dd>
          </template>
        </dl>

        <h3>Verification runs</h3>
        <p v-if="!selected.verifications.length" class="lead">No rescan has started for this change.</p>
        <ul v-else class="runs">
          <li v-for="r in selected.verifications" :key="r.id">
            <span class="kind">{{ r.state }}</span>
            <span class="mono">{{ r.scan_kind ?? 'no rescan' }}</span>
            <span>started {{ new Date(r.created_at).toLocaleString() }}</span>
            <span v-if="r.completed_at">finished {{ new Date(r.completed_at).toLocaleString() }}</span>
            <span v-else>deadline {{ new Date(r.deadline_at).toLocaleString() }}</span>
            <span v-if="r.reason" class="wrap"><UntrustedText :text="r.reason" /></span>
          </li>
        </ul>

        <template v-if="mayRequest">
          <h3>Rollback</h3>
          <p v-if="blocker" class="lead">{{ blocker }}</p>
          <template v-else>
            <label class="field">
              <span class="lbl">Why roll this change back?</span>
              <textarea v-model="reason" rows="3" maxlength="2000" />
            </label>
            <div class="acts">
              <button class="btn primary" :disabled="busy || !rollbackReasonReady(reason)"
                      @click="requestRollback(selected)">Request rollback</button>
            </div>
          </template>
        </template>
      </section>
    </div>
  </div>
</template>

<style scoped>
.panel { display: flex; flex-direction: column; gap: .7rem; padding: 1.1rem 1.25rem; margin-bottom: 1rem; }
.stepup { max-width: 34rem; border-color: var(--ink-muted); }
h2 { margin: 0; font-size: 1rem; font-weight: 640; text-transform: none; color: var(--ink); }
h3 { margin: .4rem 0 0; font-size: .8rem; font-weight: 620; color: var(--ink-muted); }
.split { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.2fr); gap: 1rem; margin-bottom: 1rem;
         align-items: start; }
.field { display: flex; flex-direction: column; gap: .35rem; }
.lbl { font-size: .74rem; color: var(--ink-muted); }
input, select, textarea {
  font: inherit; font-size: .84rem; padding: .42rem .6rem; border-radius: 7px;
  border: 1px solid var(--rule); background: var(--plane); color: var(--ink);
}
.lead { margin: 0; font-size: .84rem; line-height: 1.55; color: var(--ink-2); }
.pad { padding: 1rem 1.25rem; }
.acts { display: flex; justify-content: flex-end; gap: .5rem; }
.failed { margin: 0 0 1rem; font-size: .82rem; color: var(--crit); }
.notice { margin: 0 0 1rem; font-size: .82rem; color: var(--ink-2); }
.rows { width: 100%; border-collapse: collapse; font-size: .84rem; }
.rows th { text-align: left; font-size: .72rem; font-weight: 600; color: var(--ink-muted);
           padding: .6rem .9rem; border-bottom: 1px solid var(--rule); }
.rows td { padding: .55rem .9rem; border-bottom: 1px solid var(--rule); vertical-align: middle; cursor: pointer; }
.rows tr.on td { background: var(--plane); }
.rows tr:last-child td { border-bottom: 0; }
.pager { display: flex; align-items: center; justify-content: space-between; gap: .5rem; padding: .6rem .9rem;
         border-top: 1px solid var(--rule); font-size: .8rem; color: var(--ink-muted); }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: .3rem .9rem; margin: 0; font-size: .84rem; }
.facts dt { color: var(--ink-muted); }
.facts dd { margin: 0; }
.runs { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: .4rem; font-size: .8rem; }
.runs li { display: flex; flex-wrap: wrap; gap: .3rem .8rem; padding: .4rem .6rem; border: 1px solid var(--rule);
           border-radius: 7px; }
.kind { font-weight: 620; }
.wrap { overflow-wrap: anywhere; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
@media (max-width: 900px) { .split { grid-template-columns: 1fr; } }
</style>
