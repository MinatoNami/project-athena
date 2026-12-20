<script setup lang="ts">
import type { CloseoutReport } from '~/utils/closeout'
import { actionCount, chainVerdict, closeoutPath, days, executorLines, screenLabel, techniqueLabel } from '~/utils/closeout'

const props = defineProps<{ findingId: string }>()

const report = ref<CloseoutReport | null>(null)
const busy = ref(false)
const error = ref('')

async function build() {
  busy.value = true
  error.value = ''
  try {
    report.value = await api<CloseoutReport>(closeoutPath(props.findingId))
  } catch (e: any) {
    error.value = e?.data?.detail || 'Could not build the close-out report'
  } finally {
    busy.value = false
  }
}

async function downloadMarkdown() {
  const text = await api<string>(closeoutPath(props.findingId, 'markdown'), { responseType: 'text' })
  const url = URL.createObjectURL(new Blob([text], { type: 'text/markdown' }))
  const a = window.document.createElement('a')
  a.href = url
  a.download = `closeout-${props.findingId}.md`
  a.click()
  revokeLater(url)
}

const chain = computed(() => (report.value ? chainVerdict(report.value.timeline.chain) : null))
</script>

<template>
  <div class="card closeout">
    <div class="head">
      <span class="lbl">Close-out report</span>
      <div class="actions">
        <button type="button" :disabled="busy" @click="build">
          {{ busy ? 'Building…' : report ? 'Rebuild' : 'Build report' }}
        </button>
        <button v-if="report" type="button" @click="downloadMarkdown">Download Markdown</button>
      </div>
    </div>
    <p v-if="error" class="error">{{ error }}</p>

    <template v-if="report">
      <p class="muted"><UntrustedText :text="report.scope.note" /></p>
      <p :class="['chain', chain?.state]">{{ chain?.text }}</p>

      <h3>Findings</h3>
      <table class="sig">
        <thead><tr><th>Finding</th><th>State</th><th>To mitigate</th><th>To remediate</th></tr></thead>
        <tbody>
          <tr v-for="f in report.findings" :key="f.id">
            <td><UntrustedText :text="f.title || f.id" /> <span class="muted">· {{ f.kind }}</span></td>
            <td>{{ f.state }}</td>
            <td class="mono tnum">{{ days(f.time_to_mitigate_days) }}</td>
            <td class="mono tnum">{{ days(f.time_to_remediate_days) }}</td>
          </tr>
        </tbody>
      </table>

      <h3>Timeline</h3>
      <p v-if="!report.timeline.events.length" class="muted">No audit events recorded.</p>
      <ol v-else class="timeline">
        <li v-for="e in report.timeline.events" :key="e.seq">
          <span class="mono tnum muted">#{{ e.seq }}</span>
          <span class="muted">{{ new Date(e.at).toLocaleString() }}</span>
          <code>{{ e.action }}</code>
          <UntrustedText :text="e.actor" />
        </li>
      </ol>
      <p v-if="report.timeline.truncated" class="muted">The timeline was truncated.</p>

      <h3>Actions</h3>
      <ul class="plain">
        <li v-for="s in report.actions" :key="s.source">
          <strong>{{ s.source }}</strong>: {{ actionCount(s) }}
          <span class="muted"> — <UntrustedText :text="s.note" /></span>
          <ul v-if="executorLines(s).length" class="plain">
            <li v-for="line in executorLines(s)" :key="line.id">
              <UntrustedText :text="line.text" /> <span class="muted">({{ line.verification }})</span>
            </li>
          </ul>
        </li>
      </ul>

      <h3>Evidence</h3>
      <p v-if="!report.evidence.items.length" class="muted">No evidence records.</p>
      <ul v-else class="plain">
        <li v-for="ev in report.evidence.items" :key="ev.id">
          <code>{{ ev.kind }}</code> <UntrustedText :text="ev.claim" />
        </li>
      </ul>

      <h4>Telemetry</h4>
      <p v-if="!report.evidence.telemetry" class="muted">Telemetry evidence is not in this report.</p>
      <template v-else>
        <p class="muted"><UntrustedText :text="report.evidence.telemetry.note" /></p>
        <ul v-if="report.evidence.telemetry.events.length" class="plain">
          <li v-for="te in report.evidence.telemetry.events" :key="te.id">
            {{ new Date(te.time).toLocaleString() }} · <UntrustedText :text="te.source_id" />
            <span v-if="te.hostname"> · <UntrustedText :text="te.hostname" /></span>
            · class {{ te.class_uid }} · <span class="muted">{{ screenLabel(te.screen) }}</span>
          </li>
        </ul>
        <p v-if="report.evidence.telemetry.missing.length" class="muted">
          {{ report.evidence.telemetry.missing.length }} referenced event(s) not found; not evidence of absence.
        </p>
      </template>

      <h3>ATT&amp;CK and D3FEND</h3>
      <p v-if="!report.attack.catalogue.available" class="muted">
        <UntrustedText :text="report.attack.catalogue.note" />
      </p>
      <p v-if="!report.attack.techniques.length" class="muted">
        <UntrustedText :text="report.attack.note" />
      </p>
      <ul v-else class="plain">
        <li v-for="t in report.attack.techniques" :key="t.id">
          <UntrustedText :text="techniqueLabel(t)" />
          <span v-if="t.countermeasures.length" class="muted"> → {{ t.countermeasures.join(', ') }}</span>
        </li>
      </ul>
      <ul v-if="report.attack.countermeasures.length" class="plain">
        <li v-for="c in report.attack.countermeasures" :key="c.id">
          <UntrustedText :text="techniqueLabel(c)" />
        </li>
      </ul>

      <p class="muted hash">Content hash <code>{{ report.content_hash }}</code></p>
    </template>
  </div>
</template>

<style scoped>
.head { display: flex; justify-content: space-between; align-items: center; gap: .6rem; }
.actions { display: flex; gap: .4rem; }
h3 { font-size: .82rem; margin: .9rem 0 .3rem; }
.chain.good { color: var(--good-ink); }
.chain.bad { color: var(--crit); font-weight: 560; }
.chain.unknown { color: var(--warn-ink); }
.sig { width: 100%; border-collapse: collapse; font-size: .8rem; }
.sig th { text-align: left; font-weight: 560; color: var(--ink-2); padding: .25rem .4rem; }
.sig td { padding: .25rem .4rem; border-top: 1px solid var(--rule); }
.timeline, .plain { margin: 0; padding-left: 1.1rem; font-size: .8rem; display: flex; flex-direction: column; gap: .2rem; }
.timeline li { display: flex; gap: .5rem; flex-wrap: wrap; }
.hash { font-size: .72rem; margin-top: .8rem; word-break: break-all; }
.error { color: var(--crit); }
</style>
