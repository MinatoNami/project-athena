<script setup lang="ts">
import {
  approvalBlocker,
  autonomyLabel,
  creationOptions,
  capDiff,
  parametersWithoutDiff,
  proposalDiffText,
  proposalStateLabel,
  requestOptions,
  serializeAssertion,
  serializeRegistration,
  webauthnAvailable,
  type Proposal,
  type SignerChallenge,
} from '~/utils/approvals'

useHead({ title: 'Fixes' })
const details = useDetails()

interface WindowRow {
  id: string
  kind: 'maintenance' | 'freeze'
  action_class: string | null
  starts_at: string
  ends_at: string
  reason: string
}

interface UserRow {
  id: string
  email: string
  role: string
}

const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const stateFilter = ref<'ready' | 'stale' | 'withdrawn' | ''>('ready')

const { data: listing, pending, error, refresh } = await useAsyncData(
  'approval-proposals',
  () => api<{ proposals: Proposal[] }>('approvals/proposals', {
    query: stateFilter.value ? { state: stateFilter.value } : {},
  }),
  { watch: [stateFilter] },
)

const { data: windows } = await useAsyncData('approval-windows', () =>
  api<{ windows: WindowRow[] }>('approvals/windows').catch(() => ({ windows: [] as WindowRow[] })),
)

const isAdmin = computed(() => me.value?.role === 'admin')
const { data: people } = await useAsyncData('approval-enrol-users', () =>
  isAdmin.value ? api<UserRow[]>('users').catch(() => [] as UserRow[]) : Promise.resolve([] as UserRow[]),
)

const selectedId = ref<string | null>(null)
const selected = ref<Proposal | null>(null)
const busy = ref(false)
const failed = ref<string | null>(null)
const notice = ref<string | null>(null)
const confirmingIdentity = ref(false)
const stepUpPassword = ref('')
const totpCode = ref('')
const pendingAction = ref<{ label: string; run: () => Promise<void> } | null>(null)
const hasWebauthn = ref(false)

const enrol = reactive({ userId: '', role: 'approver' as 'approver' | 'admin', label: '' })

onMounted(() => {
  hasWebauthn.value = webauthnAvailable()
})

const now = Date.now()
const activeWindows = computed(() =>
  (windows.value?.windows ?? []).filter((w) => Date.parse(w.starts_at) <= now && Date.parse(w.ends_at) > now),
)
const blocker = computed(() => (selected.value ? approvalBlocker(me.value, selected.value) : null))
const diff = computed(() => capDiff(proposalDiffText(selected.value)))
const otherParameters = computed(() => parametersWithoutDiff(selected.value?.change_record.parameters))
const canOperate = computed(() => me.value?.role === 'operator' || me.value?.role === 'admin')

function pretty(value: unknown): string {
  return JSON.stringify(value, null, 2) ?? ''
}

function evidenceEntries(item: Record<string, unknown>): [string, string][] {
  return Object.entries(item)
    .filter(([key]) => key !== 'kind')
    .map(([key, value]) => [key, typeof value === 'string' ? value : JSON.stringify(value)])
}

async function open(id: string) {
  selectedId.value = id
  failed.value = null
  notice.value = null
  try {
    selected.value = await api<Proposal>(`approvals/proposals/${id}`)
  } catch (e: any) {
    selected.value = null
    failed.value = errorDetail(e, 'The proposal did not load.')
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
    if (e?.name === 'NotAllowedError') {
      failed.value = `${label} was cancelled at the security key.`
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

async function assert(challenge: SignerChallenge) {
  const credential = (await navigator.credentials.get({
    publicKey: requestOptions(challenge) as PublicKeyCredentialRequestOptions,
  })) as PublicKeyCredential | null
  if (!credential) throw new Error('The security key returned nothing.')
  return serializeAssertion({
    id: credential.id,
    type: credential.type,
    response: credential.response as AuthenticatorAssertionResponse,
  })
}

function approve(proposal: Proposal) {
  const recordId = proposal.change_record.id
  return perform('Approve', async () => {
    const challenge = await api<SignerChallenge>(`change-records/${recordId}/approval-challenge`, {
      method: 'POST',
    })
    const credential = await assert(challenge)
    const granted = await api<{ grant_id: string; expires_at: string }>(
      `change-records/${recordId}/approvals`,
      { method: 'POST', body: { challenge_id: challenge.challenge_id, credential } },
    )
    notice.value = `Approved. Grant ${granted.grant_id} is valid until ${new Date(granted.expires_at).toLocaleString()}.`
  })
}

function withdrawProposal(proposal: Proposal) {
  return perform('Withdraw', async () => {
    await api(`approvals/proposals/${proposal.id}/withdraw`, { method: 'POST' })
    notice.value = 'The proposal is withdrawn.'
  })
}

function enrolKey() {
  const person = (people.value ?? []).find((p) => p.id === enrol.userId)
  if (!person) return
  return perform('Enrol security key', async () => {
    const created = (await navigator.credentials.create({
      publicKey: creationOptions({
        userId: person.id,
        userName: person.email,
        rpName: 'Athena',
        challenge: crypto.getRandomValues(new Uint8Array(32)),
      }) as PublicKeyCredentialCreationOptions,
    })) as PublicKeyCredential | null
    if (!created) throw new Error('The security key returned nothing.')
    const registration = serializeRegistration({
      id: created.id,
      type: created.type,
      response: created.response as AuthenticatorAttestationResponse,
    })
    const challenge = await api<SignerChallenge>('signer/enrolments/challenge', {
      method: 'POST',
      body: {
        user_id: person.id,
        role: enrol.role,
        registration,
        label: enrol.label.trim() || null,
      },
    })
    const credential = await assert(challenge)
    await api('signer/enrolments', {
      method: 'POST',
      body: { challenge_id: challenge.challenge_id, credential },
    })
    enrol.label = ''
    notice.value = `The security key is enrolled for ${person.email} as ${enrol.role}.`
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
            ? 'Changes Athena has planned and dry-run. An approver who did not request a change confirms it with a security key; the signer re-checks everything before it issues a grant.'
            : 'Changes Athena suggests. Nothing here happens until someone approves it.' }}
        </p>
      </div>
      <div class="actions">
        <DetailsToggle />
        <select v-if="details" v-model="stateFilter" aria-label="Show proposals">
          <option value="ready">Ready</option>
          <option value="stale">Stale</option>
          <option value="withdrawn">Withdrawn</option>
          <option value="">All</option>
        </select>
        <button class="btn" :disabled="pending" @click="refresh()">Refresh</button>
      </div>
    </div>

    <FixTabs />

    <section v-for="w in activeWindows.filter((w) => w.kind === 'freeze')" :key="w.id" class="card panel freeze"
             role="status">
      <strong>Change freeze{{ w.action_class ? ` for ${w.action_class}` : '' }} until
        {{ new Date(w.ends_at).toLocaleString() }}.</strong>
      <UntrustedText :text="w.reason" />
    </section>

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

    <StateBlock v-if="error" kind="error" title="Cannot read the proposals">
      {{ errorDetail(error, 'The list did not load.') }}
      <template #actions><button class="btn primary" @click="refresh()">Retry</button></template>
    </StateBlock>

    <div v-else class="split">
      <section class="card">
        <p v-if="!listing?.proposals.length" class="lead pad">
          <template v-if="details">Nothing is waiting here.</template>
          <template v-else>
            Nothing is waiting for you. To see what you can update yourself, open
            <NuxtLink to="/findings">Problems</NuxtLink>.
          </template>
        </p>
        <table v-else class="rows">
          <thead>
            <tr>
              <th scope="col">Change</th>
              <th v-if="details" scope="col">Action</th>
              <th scope="col">State</th>
              <th v-if="details" scope="col">Autonomy</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="p in listing.proposals" :key="p.id" :class="{ on: p.id === selectedId }"
                @click="open(p.id)">
              <td class="wrap">
                <button class="rowbtn" :aria-pressed="p.id === selectedId" @click.stop="open(p.id)">
                  <UntrustedText :text="p.summary" />
                </button>
              </td>
              <td v-if="details" class="mono">{{ p.change_record.action }}</td>
              <td>{{ proposalStateLabel(p) }}<span v-if="p.rollout_stage !== 'single'"> · {{ p.rollout_stage }}</span></td>
              <td v-if="details">{{ p.autonomy_level ?? 0 }}</td>
            </tr>
          </tbody>
        </table>
      </section>

      <section v-if="selected" class="card panel detail" aria-labelledby="proposal-title">
        <h2 id="proposal-title"><UntrustedText :text="selected.summary" /></h2>
        <dl class="facts">
          <dt>Action</dt><dd class="mono">{{ selected.change_record.action }}</dd>
          <dt>Target</dt><dd class="mono wrap"><UntrustedText :text="selected.change_record.target" /></dd>
          <dt>State</dt><dd>{{ proposalStateLabel(selected) }}</dd>
          <dt>Autonomy</dt><dd>{{ autonomyLabel(selected.autonomy?.level) }}</dd>
          <dt>Requested by</dt><dd class="mono">{{ selected.requested_by }}</dd>
          <dt>Dry-run digest</dt><dd class="mono wrap">{{ selected.change_record.dry_run_digest }}</dd>
          <template v-if="selected.change_record.finding_id">
            <dt>Finding</dt>
            <dd><NuxtLink :to="`/findings/${selected.change_record.finding_id}`" class="mono">{{ selected.change_record.finding_id }}</NuxtLink>
              (advisory revision {{ selected.change_record.advisory_revision }})</dd>
          </template>
        </dl>

        <h3>Evidence</h3>
        <ul class="evidence">
          <li v-for="(item, i) in selected.evidence ?? []" :key="i">
            <span class="kind">{{ String(item.kind ?? 'evidence') }}</span>
            <span v-for="[key, value] in evidenceEntries(item)" :key="key" class="pair">
              <span class="lbl">{{ key }}</span> <UntrustedText :text="value" />
            </span>
          </li>
        </ul>

        <h3>Dry run</h3>
        <pre class="code"><UntrustedText :text="pretty(selected.change_record.dry_run_output)" /></pre>

        <template v-if="Object.keys(otherParameters).length">
          <h3>Parameters</h3>
          <pre class="code"><UntrustedText :text="pretty(otherParameters)" /></pre>
        </template>

        <template v-if="diff.lines.length">
          <h3>Diff</h3>
          <p v-if="diff.truncated" class="lead" role="status">
            Truncated: showing {{ diff.shownChars.toLocaleString() }} of {{ diff.totalChars.toLocaleString() }} characters.
            The approved grant covers the whole diff, whose digest is in the parameters.
          </p>
          <pre class="code diff" tabindex="0" aria-label="Proposed diff"><span v-for="(line, i) in diff.lines" :key="i" :class="line.kind"><UntrustedText :text="line.text" />
</span></pre>
        </template>

        <p v-if="blocker" class="lead">{{ blocker }}</p>
        <p v-else-if="!hasWebauthn" class="lead">This browser cannot use a security key.</p>
        <div class="acts">
          <button v-if="canOperate && selected.state === 'ready' && selected.change_record.state === 'proposed'"
                  class="btn" :disabled="busy" @click="withdrawProposal(selected)">Withdraw</button>
          <button class="btn primary" :disabled="busy || !!blocker || !hasWebauthn" @click="approve(selected)">
            Approve with security key
          </button>
        </div>
      </section>
    </div>

    <section v-if="isAdmin && (details || listing?.proposals.length)" class="card panel" aria-labelledby="enrol-title">
      <h2 id="enrol-title">Enrol an approver's security key</h2>
      <p class="lead">
        Insert the approver's key and register it here, then confirm with your own admin key. The signer
        accepts the new key only with your proof.
      </p>
      <div class="grid">
        <label class="field">
          <span class="lbl">Person</span>
          <select v-model="enrol.userId">
            <option value="" disabled>Choose a person</option>
            <option v-for="p in (people ?? []).filter((p) => p.role === 'approver' || p.role === 'admin')"
                    :key="p.id" :value="p.id">{{ p.email }} ({{ p.role }})</option>
          </select>
        </label>
        <label class="field">
          <span class="lbl">Signs as</span>
          <select v-model="enrol.role">
            <option value="approver">Approver</option>
            <option value="admin">Admin</option>
          </select>
        </label>
        <label class="field">
          <span class="lbl">Label</span>
          <input v-model="enrol.label" maxlength="200" autocomplete="off" />
        </label>
      </div>
      <div class="acts">
        <button class="btn primary" :disabled="busy || !enrol.userId || !hasWebauthn" @click="enrolKey">
          Register key
        </button>
      </div>
    </section>
  </div>
</template>

<style scoped>
.panel { display: flex; flex-direction: column; gap: .7rem; padding: 1.1rem 1.25rem; margin-bottom: 1rem; }
.stepup { max-width: 34rem; border-color: var(--ink-muted); }
.freeze { border-color: var(--crit); font-size: .84rem; }
h2 { margin: 0; font-size: 1rem; font-weight: 640; text-transform: none; color: var(--ink); }
h3 { margin: .4rem 0 0; font-size: .8rem; font-weight: 620; color: var(--ink-muted); }
.split { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.3fr); gap: 1rem; margin-bottom: 1rem;
         align-items: start; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(12rem, 1fr)); gap: .6rem; }
.field { display: flex; flex-direction: column; gap: .35rem; }
.lbl { font-size: .74rem; color: var(--ink-muted); }
input, select {
  font: inherit; font-size: .84rem; padding: .42rem .6rem; border-radius: 7px;
  border: 1px solid var(--line-strong); background: var(--plane); color: var(--ink);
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
.facts { display: grid; grid-template-columns: max-content 1fr; gap: .3rem .9rem; margin: 0; font-size: .84rem; }
.facts dt { color: var(--ink-muted); }
.facts dd { margin: 0; }
.evidence { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: .4rem; font-size: .8rem; }
.evidence li { display: flex; flex-wrap: wrap; gap: .3rem .8rem; padding: .4rem .6rem; border: 1px solid var(--rule);
               border-radius: 7px; }
.kind { font-weight: 620; }
.pair { overflow-wrap: anywhere; }
.code { margin: 0; padding: .6rem .8rem; background: var(--plane); border-radius: 7px; font-size: .76rem;
        max-height: 24rem; overflow: auto; white-space: pre; }
.diff .add { color: var(--good-ink); }
.diff .del { color: var(--crit); }
.diff .hunk { color: var(--ink-muted); }
.diff .meta { font-weight: 600; }
.wrap { overflow-wrap: anywhere; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
@media (max-width: 900px) { .split { grid-template-columns: 1fr; } }
</style>
