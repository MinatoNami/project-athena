<script setup lang="ts">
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

function technique(id: string | null): string {
  if (!id) return ''
  const label = catalogue.value?.d3fend.techniques[id]
  return label ? `${id} ${label}` : id
}

function actionSteps(entry: PlaybookEntry): PlaybookStep[] {
  return entry.summary.steps.filter((s) => s.type === 'action')
}

async function reload() {
  await Promise.all([refresh(), refreshRuns()])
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
          operator.
        </p>
      </div>
      <div class="actions">
        <button class="btn" @click="reload()">Refresh</button>
      </div>
    </div>

    <RowSkeleton v-if="pending && !catalogue" :rows="4" />
    <StateBlock v-else-if="error" kind="error" title="Cannot reach Athena">
      The core service did not answer.
      <template #actions><button class="btn primary" @click="reload()">Retry</button></template>
    </StateBlock>

    <template v-else-if="catalogue">
      <div v-for="entry in catalogue.playbooks" :key="entry.playbook_id" class="card playbook">
        <h2><UntrustedText :text="entry.name" /></h2>
        <p class="muted">
          <span v-if="entry.shipped">Shipped</span><span v-else>Imported</span>
          <span v-if="entry.latest_version"> · version {{ entry.latest_version.version }}</span>
          <span v-else> · not yet stored</span>
        </p>
        <p v-if="entry.summary.description"><UntrustedText :text="entry.summary.description" /></p>
        <table class="steps">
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

      <div class="card">
        <div class="runs-head">
          <h2>Runs</h2>
          <select v-model="stateFilter" aria-label="Run state">
            <option value="">All</option>
            <option value="active">Active</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
          </select>
        </div>
        <p v-if="!runs?.runs.length" class="muted">No runs yet.</p>
        <table v-else class="runs">
          <thead>
            <tr><th>Playbook</th><th>Finding</th><th>State</th><th>Started</th><th>By</th></tr>
          </thead>
          <tbody>
            <tr v-for="run in runs.runs" :key="run.id">
              <td><UntrustedText :text="run.playbook_name" /> v{{ run.version }}</td>
              <td><NuxtLink :to="`/findings/${run.finding_id}`">{{ run.finding_id.slice(0, 8) }}</NuxtLink></td>
              <td>
                {{ run.state }}
                <span v-if="run.failure_reason" class="muted">: <UntrustedText :text="run.failure_reason" /></span>
              </td>
              <td>{{ new Date(run.created_at).toLocaleString() }}</td>
              <td>{{ run.started_by }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <p class="muted attribution">
        Countermeasure ids from {{ catalogue.d3fend.source }} {{ catalogue.d3fend.version }}
        ({{ catalogue.d3fend.licence }}).
        <span v-if="catalogue.tracecat_enabled">Tracecat export is configured.</span>
        <span v-else>Tracecat export is off.</span>
      </p>
    </template>
  </div>
</template>

<style scoped>
.playbook h2,
.runs-head h2 {
  margin: 0 0 4px;
}
.runs-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.steps,
.runs {
  width: 100%;
  border-collapse: collapse;
  margin-top: 8px;
}
.steps th,
.steps td,
.runs th,
.runs td {
  text-align: left;
  padding: 6px 8px;
  border-bottom: 1px solid var(--line, #e5e5e5);
}
.muted {
  color: var(--muted, #666);
}
.card + .card {
  margin-top: 16px;
}
.attribution {
  margin-top: 16px;
  font-size: 12px;
}
</style>
