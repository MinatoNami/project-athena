<script setup lang="ts">
import type { Availability, TacticCoverage, TelemetrySource } from '~/utils/telemetryCoverage'
import {
  FRESHNESS_LABEL,
  completeness,
  formatDuration,
  gapSummary,
  sourceFreshness,
  tacticRows,
} from '~/utils/telemetryCoverage'

const props = defineProps<{
  sources: Availability<TelemetrySource[]>
  detection: Availability<TacticCoverage[]>
}>()

const now = ref(Date.now())
onMounted(() => { now.value = Date.now() })

const rows = computed(() => {
  if (props.sources.state !== 'available') return []
  return props.sources.data.map((s) => {
    const freshness = sourceFreshness(s, now.value)
    const gaps = gapSummary(s.gaps, now.value)
    return { s, freshness, gaps, done: completeness(s) }
  })
})

const counts = computed(() => {
  const out = { fresh: 0, stale: 0, silent: 0, never: 0, complete: 0 }
  for (const r of rows.value) {
    out[r.freshness] += 1
    if (r.done.complete) out.complete += 1
  }
  return out
})

const tactics = computed(() =>
  props.detection.state === 'available' ? tacticRows(props.detection.data) : [],
)

function count(value: number | null): string {
  return value === null ? 'unknown' : value.toLocaleString()
}

function when(value: string | null): string {
  return value ? new Date(value).toLocaleString() : 'never'
}
</script>

<template>
  <div class="wrapper">
    <div class="card">
      <span class="lbl">Telemetry sources</span>

      <StateBlock
        v-if="sources.state === 'unavailable'" kind="never"
        title="Telemetry coverage is not available"
      >
        {{ sources.reason }} Without it, no source can be shown as receiving, so nothing
        here counts as covered.
      </StateBlock>

      <StateBlock
        v-else-if="!rows.length" kind="never" title="No telemetry sources are configured"
      >
        Nothing is sending events, so runtime activity is unobserved, not clean.
      </StateBlock>

      <template v-else>
        <div class="tiles">
          <StatTile label="Complete" :value="counts.complete" :of="`of ${rows.length}`"
                    :status="counts.complete === rows.length ? 'good' : 'warn'" />
          <StatTile label="Receiving" :value="counts.fresh" :of="`of ${rows.length}`"
                    :status="counts.fresh === rows.length ? 'good' : 'warn'" />
          <StatTile v-if="counts.stale" label="Quiet" :value="counts.stale" of="past their window"
                    status="warn" />
          <StatTile v-if="counts.silent" label="In a gap" :value="counts.silent" of="right now"
                    status="bad" />
          <StatTile v-if="counts.never" label="Never received" :value="counts.never"
                    of="unobserved, not clean" status="bad" />
        </div>

        <table class="sig">
          <thead>
            <tr>
              <th>Source</th><th>State</th><th>Window</th><th>Last event</th><th>Last ingest</th>
              <th>Accepted</th><th>Rejected</th><th>Over budget</th><th>Gaps</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in rows" :key="`${r.s.source}:${r.s.kind}`" :class="r.freshness">
              <td>
                <UntrustedText :text="r.s.source" />
                <span v-if="r.s.kind" class="muted"> · <UntrustedText :text="r.s.kind" /></span>
              </td>
              <td><span class="pill" :class="r.freshness">{{ FRESHNESS_LABEL[r.freshness] }}</span></td>
              <td>
                <span class="pill" :class="r.done.complete ? 'fresh' : 'incomplete'">{{ r.done.label }}</span>
              </td>
              <td class="muted">{{ when(r.s.last_event_at) }}</td>
              <td class="muted">{{ when(r.s.last_ingest_at) }}</td>
              <td class="mono tnum">{{ count(r.s.accepted) }}</td>
              <td class="mono tnum">{{ count(r.s.rejected) }}</td>
              <td class="mono tnum">{{ count(r.s.over_budget) }}</td>
              <td class="muted">
                <template v-if="!r.gaps.count">none recorded</template>
                <template v-else>
                  {{ r.gaps.count }} · {{ formatDuration(r.gaps.totalMs) }} unobserved{{ r.gaps.open ? ', still open' : '' }}
                  <span class="reasons">
                    <span v-for="g in r.gaps.reasons" :key="g.reason" class="reason" :class="g.reason">
                      {{ g.label }}{{ g.count > 1 ? ` ×${g.count}` : '' }}
                    </span>
                  </span>
                </template>
              </td>
            </tr>
          </tbody>
        </table>
        <p class="note muted">
          A gap is time a source did not report, was dropped over budget, or aged out of
          retention. Anything that happened then was not seen. Only a receiving source with no
          gaps in the window counts as complete.
        </p>
      </template>
    </div>

    <div class="card">
      <span class="lbl">Detection coverage by ATT&amp;CK tactic</span>

      <StateBlock
        v-if="detection.state === 'unavailable'" kind="never"
        title="Detection coverage is not available"
      >
        {{ detection.reason }} No tactic is shown as covered until detection rules report it.
      </StateBlock>

      <ul v-else class="tactics">
        <li v-for="t in tactics" :key="t.tactic" :class="{ unknown: t.ratio === null }">
          <span class="tname"><UntrustedText :text="t.tactic" /></span>
          <span class="bar" :aria-hidden="true">
            <span v-if="t.ratio !== null" class="fill" :style="{ width: `${Math.round(t.ratio * 100)}%` }" />
            <span v-else class="hatch" />
          </span>
          <span class="muted tlabel">{{ t.label }}</span>
        </li>
      </ul>
    </div>
  </div>
</template>

<style scoped>
.wrapper { display: flex; flex-direction: column; gap: .7rem; margin-bottom: 1rem; }
.tiles { display: flex; gap: 1.8rem; flex-wrap: wrap; margin: .5rem 0 .8rem; }
.sig { width: 100%; border-collapse: collapse; font-size: .8rem; }
.sig th { text-align: left; font-weight: 560; color: var(--ink-2); padding: .3rem .4rem; }
.sig td { padding: .3rem .4rem; border-top: 1px solid var(--rule); }
.pill { font-size: .72rem; padding: .05rem .4rem; border-radius: 6px; background: var(--plane); }
.pill.fresh { color: var(--good-ink); }
.pill.stale { color: var(--warn-ink); }
.pill.silent, .pill.never { color: var(--crit); }
.pill.incomplete { color: var(--warn-ink); }
.reasons { display: flex; flex-wrap: wrap; gap: .25rem; margin-top: .15rem; }
.reason { font-size: .7rem; padding: 0 .35rem; border-radius: 5px; background: var(--plane); }
.reason.over_budget, .reason.expired { color: var(--warn-ink); }
.reason.silence, .reason.unobserved, .reason.unknown { color: var(--crit); }
.note { font-size: .75rem; margin: .5rem 0 0; }
.tactics { list-style: none; margin: .5rem 0 0; padding: 0; display: flex; flex-direction: column; gap: .3rem; }
.tactics li { display: grid; grid-template-columns: 11rem 1fr 9rem; gap: .6rem; align-items: center; font-size: .8rem; }
.bar { height: .5rem; border-radius: 4px; background: var(--plane); overflow: hidden; display: block; }
.fill { display: block; height: 100%; background: var(--good); }
.bar .hatch { display: block; height: 100%; }
.tlabel { text-align: right; }
</style>
