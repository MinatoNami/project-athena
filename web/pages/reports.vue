<script setup lang="ts">
import type { CsafVersion, RegulatoryEvent, RegulatoryReport, ReportingConfig } from '~/utils/reports'

useHead({ title: 'Reports' })

const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const { data: config, error: configError } = await useAsyncData('reporting-config', () =>
  api<ReportingConfig>('reports/config'),
)
const { data: events, pending, error, refresh } = await useAsyncData('reporting-events', () =>
  api<{ items: RegulatoryEvent[] }>('reports'),
)

const now = ref(new Date())
onMounted(() => {
  const timer = window.setInterval(() => { now.value = new Date() }, 60_000)
  onBeforeUnmount(() => window.clearInterval(timer))
})

const regimes = computed(() => enabledReportingRegimes(config.value))
const drafter = computed(() => canDraftReports(me.value?.role))
const submitter = computed(() => canRecordReportSubmission(me.value?.role))

const form = reactive({
  regime: '' as '' | 'cra' | 'nis2',
  trigger: '',
  product: '',
  title: '',
  summary: '',
  awareAt: '',
  findingId: '',
})
const chosen = computed(() => regimes.value.find((r) => r.regime === form.regime) ?? null)
watch(chosen, (r) => {
  form.trigger = r?.triggers[0]?.trigger ?? ''
  form.product = r?.products?.[0]?.key ?? ''
})

const busy = ref(false)
const failed = ref<string | null>(null)
const notice = ref<string | null>(null)
const confirmingIdentity = ref(false)
const stepUpPassword = ref('')
const totpCode = ref('')
const pendingAction = ref<{ label: string; run: () => Promise<void> } | null>(null)
const editing = ref<{ eventId: string; stage: string; text: string } | null>(null)
const submitting = ref<{ eventId: string; stage: string; reference: string; at: string } | null>(null)
const measure = ref<{ eventId: string; at: string } | null>(null)
const csafVersion = ref<CsafVersion>('2.0')

function isoOrNull(local: string): string | null {
  if (!local) return null
  const d = new Date(local)
  return Number.isNaN(d.getTime()) ? null : d.toISOString()
}

function when(value: string | null) {
  return value ? new Date(value).toLocaleString() : ''
}

async function perform(label: string, run: () => Promise<void>) {
  busy.value = true
  failed.value = null
  notice.value = null
  try {
    await run()
    pendingAction.value = null
    await refresh()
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

function openEvent() {
  const body: Record<string, unknown> = {
    regime: form.regime,
    trigger: form.trigger,
    title: form.title.trim(),
    summary: form.summary,
  }
  const aware = isoOrNull(form.awareAt)
  if (aware) body.aware_at = aware
  if (form.regime === 'cra') body.product_key = form.product
  if (form.findingId.trim()) body.finding_id = form.findingId.trim()
  return perform('Open reporting record', async () => {
    await api('reports', { method: 'POST', body })
    form.title = ''
    form.summary = ''
    form.findingId = ''
    form.awareAt = ''
    notice.value = 'Drafts are ready for review. Athena will remind you before each deadline.'
  })
}

function stagePath(eventId: string, stage: string, action: string) {
  return `reports/${eventId}/stages/${stage}/${action}`
}

function saveDraft() {
  const e = editing.value
  if (!e) return
  return perform('Save draft', async () => {
    await api(stagePath(e.eventId, e.stage, 'draft'), { method: 'POST', body: { text: e.text } })
    editing.value = null
  })
}

function regenerate(event: RegulatoryEvent, report: RegulatoryReport) {
  return perform('Regenerate draft', async () => {
    await api(stagePath(event.id, report.stage, 'regenerate'), { method: 'POST' })
  })
}

function markReady(event: RegulatoryEvent, report: RegulatoryReport) {
  return perform('Mark ready', async () => {
    await api(stagePath(event.id, report.stage, 'ready'), { method: 'POST' })
  })
}

function recordSubmission() {
  const s = submitting.value
  if (!s) return
  const body: Record<string, unknown> = { reference: s.reference.trim() }
  const at = isoOrNull(s.at)
  if (at) body.submitted_at = at
  return perform('Record submission', async () => {
    await api(stagePath(s.eventId, s.stage, 'submitted'), { method: 'POST', body })
    submitting.value = null
    notice.value = 'The submission is recorded in the audit log.'
  })
}

function recordMeasure() {
  const m = measure.value
  const at = m ? isoOrNull(m.at) : null
  if (!m || !at) return
  return perform('Record corrective measure', async () => {
    await api(`reports/${m.eventId}/corrective-measure`, { method: 'POST', body: { available_at: at } })
    measure.value = null
  })
}

async function exportCsaf() {
  failed.value = null
  try {
    await downloadJson(csafVexPath(csafVersion.value), `athena.csaf-${csafVersion.value}-vex.json`)
  } catch (e: any) {
    failed.value = errorDetail(e, 'The CSAF VEX document could not be produced.')
  }
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">
        <h1>Reports</h1>
        <p>
          Regulatory reporting timers and drafts. Athena drafts and reminds; a person decides whether,
          what and where to report, submits it outside Athena, and records the submission here.
        </p>
      </div>
      <div class="actions">
        <button class="btn" :disabled="pending" @click="refresh()">Refresh</button>
      </div>
    </div>

    <p class="disclaimer" role="note">
      <strong>Workflow support, not legal advice.</strong>
      {{ config?.disclaimer ?? 'Athena supports the reporting workflow and is not legal advice.' }}
    </p>

    <StateBlock v-if="configError" kind="error" title="Cannot read the reporting settings">
      {{ errorDetail(configError, 'The settings did not load.') }}
    </StateBlock>

    <section v-else-if="config" class="card panel">
      <h2>Regimes</h2>
      <table class="rows">
        <thead>
          <tr>
            <th scope="col">Regime</th>
            <th scope="col">Status</th>
            <th scope="col">Report destination</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in config.regimes" :key="r.regime" :class="{ off: !r.enabled }">
            <td>{{ r.name }}</td>
            <td class="wrap">
              <template v-if="r.enabled && r.regime === 'cra'">
                On for products you manufacture: {{ (r.products ?? []).map((p) => p.name).join(', ') }}
              </template>
              <template v-else-if="r.enabled">On</template>
              <template v-else>Off</template>
            </td>
            <td class="wrap">{{ r.destination || 'Not configured' }}</td>
          </tr>
        </tbody>
      </table>
      <p v-if="!regimes.length" class="lead">
        Both regimes are off. An administrator turns NIS2 on with <span class="mono">ATHENA_REPORTING_NIS2_ENABLED</span>,
        and CRA by naming the products you manufacture in <span class="mono">ATHENA_REPORTING_CRA_MANUFACTURER_PRODUCTS</span>.
      </p>
    </section>

    <section v-if="drafter && regimes.length" class="card panel">
      <h2>Open a reporting record</h2>
      <div class="grid">
        <label class="field">
          <span class="lbl">Regime</span>
          <select v-model="form.regime">
            <option value="" disabled>Choose</option>
            <option v-for="r in regimes" :key="r.regime" :value="r.regime">{{ r.name }}</option>
          </select>
        </label>
        <label v-if="chosen" class="field wide">
          <span class="lbl">Trigger</span>
          <select v-model="form.trigger">
            <option v-for="t in chosen.triggers" :key="t.trigger" :value="t.trigger">{{ t.name }}</option>
          </select>
        </label>
        <label v-if="form.regime === 'cra'" class="field">
          <span class="lbl">Product</span>
          <select v-model="form.product">
            <option v-for="p in chosen?.products ?? []" :key="p.key" :value="p.key">{{ p.name }}</option>
          </select>
        </label>
        <label class="field wide">
          <span class="lbl">Title</span>
          <input v-model="form.title" maxlength="300" autocomplete="off" />
        </label>
        <label class="field">
          <span class="lbl">Became aware (blank for now)</span>
          <input v-model="form.awareAt" type="datetime-local" />
        </label>
        <label class="field">
          <span class="lbl">Finding id (optional)</span>
          <input v-model="form.findingId" class="mono" autocomplete="off" maxlength="36" />
        </label>
        <label class="field full">
          <span class="lbl">Summary</span>
          <textarea v-model="form.summary" rows="3" maxlength="20000" />
        </label>
      </div>
      <div class="acts">
        <button class="btn primary" :disabled="busy || !form.regime || !form.trigger || !form.title.trim()"
                @click="openEvent">Open and draft</button>
      </div>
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

    <StateBlock v-if="error" kind="error" title="Cannot read the reporting records">
      {{ errorDetail(error, 'The list did not load.') }}
      <template #actions><button class="btn primary" @click="refresh()">Retry</button></template>
    </StateBlock>

    <p v-else-if="events && !events.items.length" class="lead">No reporting records yet.</p>

    <section v-for="event in events?.items ?? []" :key="event.id" class="card panel">
      <h2><UntrustedText :text="event.title" /></h2>
      <p class="lead">
        {{ event.regime_name }}<template v-if="event.product_key"> · product {{ event.product_key }}</template>
        · became aware {{ when(event.aware_at) }}
        <template v-if="event.finding_id"> · <NuxtLink :to="`/findings/${event.finding_id}`">finding</NuxtLink></template>
      </p>
      <p class="lead">Destination: {{ event.destination || 'not configured' }}</p>
      <p v-if="event.trigger === 'exploited_vulnerability'" class="lead">
        Corrective or mitigating measure available:
        {{ event.corrective_measure_at ? when(event.corrective_measure_at) : 'not yet recorded' }}
        <button v-if="drafter" class="btn" :disabled="busy" @click="measure = { eventId: event.id, at: '' }">Record</button>
      </p>
      <div v-if="measure?.eventId === event.id" class="inline">
        <input v-model="measure.at" type="datetime-local" aria-label="Measure available at" />
        <button class="btn" @click="measure = null">Cancel</button>
        <button class="btn primary" :disabled="busy || !measure.at" @click="recordMeasure">Save</button>
      </div>

      <table class="rows">
        <thead>
          <tr>
            <th scope="col">Stage</th>
            <th scope="col">Deadline</th>
            <th scope="col">State</th>
            <th scope="col"><span class="sr">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          <template v-for="report in event.reports" :key="report.id">
            <tr :class="{ late: report.overdue }">
              <td>{{ report.stage_name }}</td>
              <td class="wrap">
                {{ reportDueText(report, now) }}
                <span v-if="report.due_at" class="sub">{{ when(report.due_at) }}</span>
              </td>
              <td class="wrap">
                {{ reportStateLabel(report.state) }}
                <span v-if="report.state === 'submitted'" class="sub">
                  {{ report.submitted_by }} · {{ when(report.submitted_at) }} · ref <UntrustedText :text="report.submission_reference ?? ''" />
                </span>
              </td>
              <td class="rowacts">
                <template v-if="report.state !== 'submitted'">
                  <button v-if="drafter" class="btn" :disabled="busy"
                          @click="editing = { eventId: event.id, stage: report.stage, text: report.draft }">Edit</button>
                  <button v-if="drafter" class="btn" :disabled="busy" @click="regenerate(event, report)">Regenerate</button>
                  <button v-if="drafter && report.state === 'draft'" class="btn" :disabled="busy"
                          @click="markReady(event, report)">Mark ready</button>
                  <button v-if="submitter && report.state === 'ready'" class="btn primary" :disabled="busy"
                          @click="submitting = { eventId: event.id, stage: report.stage, reference: '', at: '' }">
                    Record submission
                  </button>
                </template>
              </td>
            </tr>
            <tr v-if="submitting?.eventId === event.id && submitting.stage === report.stage">
              <td colspan="4">
                <div class="inline">
                  <input v-model="submitting.reference" placeholder="Reference the authority gave you" maxlength="500" />
                  <input v-model="submitting.at" type="datetime-local" aria-label="Submitted at (blank for now)" />
                  <button class="btn" @click="submitting = null">Cancel</button>
                  <button class="btn primary" :disabled="busy || !submitting.reference.trim()" @click="recordSubmission">
                    I submitted it
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="editing?.eventId === event.id && editing.stage === report.stage">
              <td colspan="4">
                <textarea v-model="editing.text" rows="16" class="draft" />
                <div class="acts">
                  <button class="btn" @click="editing = null">Cancel</button>
                  <button class="btn primary" :disabled="busy || !editing.text.trim()" @click="saveDraft">Save draft</button>
                </div>
              </td>
            </tr>
            <tr v-else>
              <td colspan="4">
                <details>
                  <summary>Draft ({{ report.drafted_by === 'athena' ? 'generated' : 'edited by ' + report.drafted_by }})</summary>
                  <pre class="draft"><UntrustedText :text="report.draft" /></pre>
                </details>
              </td>
            </tr>
          </template>
        </tbody>
      </table>
    </section>

    <section class="card panel">
      <h2>CSAF VEX export</h2>
      <p class="lead">
        A CSAF VEX document for every vulnerability finding, checked against the vendored OASIS schema before
        download. known_not_affected appears only where a person recorded the decision.
      </p>
      <div class="inline">
        <select v-model="csafVersion" aria-label="CSAF version">
          <option value="2.0">CSAF 2.0 (default)</option>
          <option value="2.1">CSAF 2.1</option>
        </select>
        <button class="btn" :disabled="!drafter" @click="exportCsaf">Download</button>
      </div>
    </section>
  </div>
</template>

<style scoped>
.panel { display: flex; flex-direction: column; gap: .7rem; padding: 1.1rem 1.25rem; margin-bottom: 1rem; }
.stepup { max-width: 34rem; border-color: var(--ink-muted); }
h2 { margin: 0; font-size: 1rem; font-weight: 640; text-transform: none; color: var(--ink); }
.disclaimer { margin: 0 0 1rem; padding: .7rem 1rem; border: 1px solid var(--rule); border-radius: 8px;
              font-size: .84rem; line-height: 1.55; color: var(--ink-2); }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(12rem, 1fr)); gap: .6rem; }
.wide { grid-column: span 2; }
.full { grid-column: 1 / -1; }
.field { display: flex; flex-direction: column; gap: .35rem; }
.lbl { font-size: .74rem; color: var(--ink-muted); }
input, select, textarea {
  font: inherit; font-size: .84rem; padding: .42rem .6rem; border-radius: 7px;
  border: 1px solid var(--rule); background: var(--plane); color: var(--ink);
}
.inline { display: flex; gap: .5rem; flex-wrap: wrap; align-items: center; }
.inline input:first-child { flex: 1 1 16rem; }
.lead { margin: 0; font-size: .84rem; line-height: 1.55; color: var(--ink-2); }
.acts { display: flex; justify-content: flex-end; gap: .5rem; }
.failed { margin: 0 0 1rem; font-size: .82rem; color: var(--crit); }
.notice { margin: 0 0 1rem; font-size: .82rem; color: var(--ink-2); }
.rows { width: 100%; border-collapse: collapse; font-size: .84rem; }
.rows th { text-align: left; font-size: .72rem; font-weight: 600; color: var(--ink-muted);
           padding: .6rem .9rem; border-bottom: 1px solid var(--rule); }
.rows td { padding: .55rem .9rem; border-bottom: 1px solid var(--rule); vertical-align: middle; }
.rows tr:last-child td { border-bottom: 0; }
.rows tr.off td { color: var(--ink-muted); }
.rows tr.late td:nth-child(2) { color: var(--crit); }
.sub { display: block; font-size: .74rem; color: var(--ink-muted); }
.wrap { overflow-wrap: anywhere; }
.rowacts { display: flex; gap: .4rem; justify-content: flex-end; flex-wrap: wrap; }
.draft { width: 100%; box-sizing: border-box; white-space: pre-wrap; font-family: var(--mono, ui-monospace, monospace);
         font-size: .8rem; line-height: 1.5; margin: .4rem 0 0; }
.sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
</style>
