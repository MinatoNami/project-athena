<script setup lang="ts">
import {
  answersComplete,
  canOperatePlaybooks,
  emptyAnswers,
  isFindingId,
  openTasks,
  stepStateLabel,
  taskCompletion,
  waitingSteps,
  type RunDetail,
  type RunStep,
} from '~/utils/playbooks'

useHead({ title: 'Playbooks' })

interface PlaybookStep {
  id: string
  type: string
  name: string
  kind: 'control' | 'executor' | 'human'
  action: string | null
  d3fend: string | null
}

interface PlaybookEntry {
  playbook_id: string
  name: string
  shipped: boolean
  latest_version: { id: string; version: number; origin: string } | null
  summary: { description: string; steps: PlaybookStep[] }
}

interface Catalogue {
  playbooks: PlaybookEntry[]
  d3fend: { source: string; version: string; url: string; licence: string; techniques: Record<string, string> }
  tracecat_enabled: boolean
}

interface RunRow {
  id: string
  playbook_id: string
  playbook_name: string
  version: number
  finding_id: string
  state: 'active' | 'completed' | 'failed'
  failure_reason: string | null
  started_by: string
  created_at: string
  finished_at: string | null
}

const route = useRoute()
const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const stateFilter = ref<'active' | 'completed' | 'failed' | ''>('')

const { data: catalogue, pending, error, refresh } = await useAsyncData('playbooks', () =>
  api<Catalogue>('playbooks'),
)

const { data: runs, refresh: refreshRuns } = await useAsyncData(
  'playbook-runs',
  () => api<{ runs: RunRow[] }>('playbooks/runs', {
    query: stateFilter.value ? { state: stateFilter.value } : {},
  }),
  { watch: [stateFilter] },
)

const canOperate = computed(() => canOperatePlaybooks(me.value))
const start = reactive({
  playbookId: '',
  findingId: typeof route.query.finding === 'string' ? route.query.finding : '',
})
const selected = ref<RunDetail | null>(null)
const answers = reactive<Record<string, Record<string, boolean | null>>>({})
const notes = reactive<Record<string, string>>({})

const busy = ref(false)
const failed = ref<string | null>(null)
const notice = ref<string | null>(null)
const confirmingIdentity = ref(false)
const stepUpPassword = ref('')
const totpCode = ref('')
const pendingAction = ref<{ label: string; run: () => Promise<void> } | null>(null)

const tasks = computed(() => openTasks(selected.value))
const waiting = computed(() => waitingSteps(selected.value))
const startReady = computed(() => !!start.playbookId && isFindingId(start.findingId))

function technique(id: string | null): string {
  if (!id) return ''
  const label = catalogue.value?.d3fend.techniques[id]
  return label ? `${id} ${label}` : id
}

function actionSteps(entry: PlaybookEntry): PlaybookStep[] {
  return entry.summary.steps.filter((s) => s.type === 'action')
}

function answersFor(step: RunStep): Record<string, boolean | null> {
  const known = answers[step.step_id]
  if (known) return known
  const fresh = emptyAnswers(step)
  answers[step.step_id] = fresh
  return answers[step.step_id] ?? fresh
}

function show(run: RunDetail) {
  selected.value = run
  for (const task of openTasks(run)) answersFor(task)
}

async function reload() {
  await Promise.all([refresh(), refreshRuns()])
}

async function open(id: string) {
  failed.value = null
  notice.value = null
  try {
    show(await api<RunDetail>(`playbooks/runs/${id}`))
  } catch (e: any) {
    selected.value = null
    failed.value = errorDetail(e, 'The run did not load.')
  }
}

async function perform(label: string, run: () => Promise<void>) {
  busy.value = true
  failed.value = null
  notice.value = null
  try {
    await run()
    pendingAction.value = null
    await reload()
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

function startRun() {
  const body = { playbook_id: start.playbookId, finding_id: start.findingId.trim() }
  return perform('Starting the run', async () => {
    show(await api<RunDetail>('playbooks/runs', { method: 'POST', body }))
    notice.value = 'The run started. Executor steps became approval proposals; human tasks are listed below.'
  })
}

function completeTask(step: RunStep, outcome: 'success' | 'failure') {
  const run = selected.value
  if (!run) return
  const body = taskCompletion(step, outcome, answersFor(step), notes[step.step_id] ?? '')
  return perform(outcome === 'success' ? 'Completing the task' : 'Recording the task as failed', async () => {
    show(await api<RunDetail>(`playbooks/runs/${run.id}/steps/${step.step_id}/complete`, { method: 'POST', body }))
    delete answers[step.step_id]
    delete notes[step.step_id]
  })
}

function advanceRun() {
  const run = selected.value
  if (!run) return
  return perform('Advancing the run', async () => {
    show(await api<RunDetail>(`playbooks/runs/${run.id}/advance`, { method: 'POST' }))
  })
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">
        <h1>Playbooks</h1>
        <p>
          Response playbooks in CACAO v2.0. Every executor step becomes an approval
          proposal; nothing runs until a human approves it. Human tasks wait for an
          operator. Runs advance on their own once an approved change settles.
        </p>
      </div>
      <div class="actions">
        <button class="btn" @click="reload()">Refresh</button>
      </div>
    </div>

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

    <RowSkeleton v-if="pending && !catalogue" :rows="4" />
    <StateBlock v-else-if="error" kind="error" title="Cannot reach Athena">
      The core service did not answer.
      <template #actions><button class="btn primary" @click="reload()">Retry</button></template>
    </StateBlock>

    <template v-else-if="catalogue">
      <section v-if="canOperate" class="card panel">
        <h2>Start a run</h2>
        <div class="grid">
          <label class="field">
            <span class="lbl">Playbook</span>
            <select v-model="start.playbookId">
              <option value="" disabled>Choose a playbook</option>
              <option v-for="entry in catalogue.playbooks" :key="entry.playbook_id" :value="entry.playbook_id">
                {{ entry.name }}
              </option>
            </select>
          </label>
          <label class="field">
            <span class="lbl">Finding id</span>
            <input v-model="start.findingId" class="mono" placeholder="00000000-0000-0000-0000-000000000000" />
          </label>
        </div>
        <div class="acts">
          <button class="btn primary" :disabled="busy || !startReady" @click="startRun">Start run</button>
        </div>
      </section>

      <section v-if="selected" class="card panel" aria-labelledby="run-title">
        <h2 id="run-title"><UntrustedText :text="selected.playbook_name" /> v{{ selected.version }}</h2>
        <p class="lead">
          Finding <NuxtLink :to="`/findings/${selected.finding_id}`">{{ selected.finding_id.slice(0, 8) }}</NuxtLink>
          · {{ selected.state }}
          <span v-if="selected.failure_reason">: <UntrustedText :text="selected.failure_reason" /></span>
        </p>

        <div v-for="task in tasks" :key="task.step_id" class="task">
          <h3><UntrustedText :text="task.name" /></h3>
          <p class="lead"><UntrustedText :text="task.instruction ?? ''" /></p>
          <fieldset v-for="name in task.outputs" :key="name" class="answer">
            <legend class="mono">{{ name }}</legend>
            <label><input v-model="answersFor(task)[name]" type="radio" :value="true" :disabled="!canOperate" /> Yes</label>
            <label><input v-model="answersFor(task)[name]" type="radio" :value="false" :disabled="!canOperate" /> No</label>
          </fieldset>
          <label class="field">
            <span class="lbl">Note (optional)</span>
            <textarea v-model="notes[task.step_id]" rows="2" maxlength="500" :disabled="!canOperate" />
          </label>
          <div v-if="canOperate" class="acts">
            <button class="btn" :disabled="busy" @click="completeTask(task, 'failure')">Mark failed</button>
            <button class="btn primary" :disabled="busy || !answersComplete(task, answersFor(task))"
                    @click="completeTask(task, 'success')">Complete task</button>
          </div>
        </div>

        <div v-if="canOperate && waiting.length" class="acts">
          <button class="btn" :disabled="busy" @click="advanceRun">Advance: propose ready steps and retry blocked ones</button>
        </div>

        <table class="rows">
          <thead>
            <tr><th>Step</th><th>Kind</th><th>D3FEND</th><th>State</th></tr>
          </thead>
          <tbody>
            <tr v-for="step in selected.steps" :key="step.step_id">
              <td>
                <UntrustedText :text="step.name" />
                <code v-if="step.action" class="sub">{{ step.action }}</code>
              </td>
              <td>{{ step.kind === 'human' ? 'Human task' : step.kind === 'executor' ? 'Executor proposal' : 'Control' }}</td>
              <td>{{ technique(step.d3fend) }}</td>
              <td>
                {{ stepStateLabel(step.state) }}
                <NuxtLink v-if="step.proposal_id" to="/approvals" class="sub">Open in Approvals</NuxtLink>
                <span v-if="step.reason" class="sub wrap"><UntrustedText :text="step.reason" /></span>
              </td>
            </tr>
          </tbody>
        </table>
      </section>

      <div v-for="entry in catalogue.playbooks" :key="entry.playbook_id" class="card panel">
        <h2><UntrustedText :text="entry.name" /></h2>
        <p class="lead">
          <span v-if="entry.shipped">Shipped</span><span v-else>Imported</span>
          <span v-if="entry.latest_version"> · version {{ entry.latest_version.version }}</span>
          <span v-else> · not yet stored</span>
        </p>
        <p v-if="entry.summary.description" class="lead"><UntrustedText :text="entry.summary.description" /></p>
        <table class="rows">
          <thead>
            <tr><th>Step</th><th>Kind</th><th>Action</th><th>D3FEND</th></tr>
          </thead>
          <tbody>
            <tr v-for="step in actionSteps(entry)" :key="step.id">
              <td><UntrustedText :text="step.name" /></td>
              <td>{{ step.kind === 'human' ? 'Human task' : 'Executor proposal' }}</td>
              <td><code v-if="step.action">{{ step.action }}</code></td>
              <td>{{ technique(step.d3fend) }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="card panel">
        <div class="runs-head">
          <h2>Runs</h2>
          <select v-model="stateFilter" aria-label="Run state">
            <option value="">All</option>
            <option value="active">Active</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
          </select>
        </div>
        <p v-if="!runs?.runs.length" class="lead">No runs yet.</p>
        <table v-else class="rows">
          <thead>
            <tr><th>Playbook</th><th>Finding</th><th>State</th><th>Started</th><th>By</th><th></th></tr>
          </thead>
          <tbody>
            <tr v-for="run in runs.runs" :key="run.id" :class="{ on: selected?.id === run.id }">
              <td><UntrustedText :text="run.playbook_name" /> v{{ run.version }}</td>
              <td><NuxtLink :to="`/findings/${run.finding_id}`">{{ run.finding_id.slice(0, 8) }}</NuxtLink></td>
              <td>
                {{ run.state }}
                <span v-if="run.failure_reason" class="sub wrap"><UntrustedText :text="run.failure_reason" /></span>
              </td>
              <td>{{ new Date(run.created_at).toLocaleString() }}</td>
              <td>{{ run.started_by }}</td>
              <td><button class="btn" @click="open(run.id)">Open</button></td>
            </tr>
          </tbody>
        </table>
      </div>

      <p class="lead attribution">
        Countermeasure ids from {{ catalogue.d3fend.source }} {{ catalogue.d3fend.version }}
        ({{ catalogue.d3fend.licence }}).
        <span v-if="catalogue.tracecat_enabled">Tracecat export is configured.</span>
        <span v-else>Tracecat export is off.</span>
      </p>
    </template>
  </div>
</template>

<style scoped>
.panel { display: flex; flex-direction: column; gap: .7rem; padding: 1.1rem 1.25rem; margin-bottom: 1rem; }
.stepup { max-width: 34rem; border-color: var(--ink-muted); }
h2 { margin: 0; font-size: 1rem; font-weight: 640; color: var(--ink); }
h3 { margin: 0; font-size: .9rem; font-weight: 620; color: var(--ink); }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(16rem, 1fr)); gap: .6rem; }
.field { display: flex; flex-direction: column; gap: .35rem; }
.lbl { font-size: .74rem; color: var(--ink-muted); }
input, select, textarea {
  font: inherit; font-size: .84rem; padding: .42rem .6rem; border-radius: 7px;
  border: 1px solid var(--rule); background: var(--plane); color: var(--ink);
}
input[type='radio'] { padding: 0; }
.lead { margin: 0; font-size: .84rem; line-height: 1.55; color: var(--ink-2); }
.acts { display: flex; justify-content: flex-end; gap: .5rem; }
.failed { margin: 0 0 1rem; font-size: .82rem; color: var(--crit); }
.notice { margin: 0 0 1rem; font-size: .82rem; color: var(--ink-2); }
.task { display: flex; flex-direction: column; gap: .5rem; padding: .8rem; border: 1px solid var(--rule); border-radius: 8px; }
.answer { display: flex; gap: 1rem; align-items: center; border: 0; padding: 0; margin: 0; font-size: .84rem; }
.answer legend { float: left; margin-right: 1rem; font-size: .8rem; }
.runs-head { display: flex; justify-content: space-between; align-items: center; }
.rows { width: 100%; border-collapse: collapse; font-size: .84rem; }
.rows th { text-align: left; font-size: .72rem; font-weight: 600; color: var(--ink-muted);
           padding: .6rem .9rem; border-bottom: 1px solid var(--rule); }
.rows td { padding: .55rem .9rem; border-bottom: 1px solid var(--rule); vertical-align: middle; }
.rows tr:last-child td { border-bottom: 0; }
.rows tr.on td { background: var(--plane); }
.sub { display: block; font-size: .74rem; color: var(--ink-muted); }
.wrap { overflow-wrap: anywhere; }
.attribution { font-size: .74rem; }
</style>
