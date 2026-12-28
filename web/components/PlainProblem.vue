<script setup lang="ts">
const props = defineProps<{ data: any }>()

const vuln = computed(() => props.data.vulnerability)
// Until something was investigated, the band is only a baseline.
const rated = computed(() => props.data.not_yet_investigated ? null : props.data.risk_band)
const level = computed(() => levelOf(
  rated.value ?? publishedSeverity(vuln.value.cvss_score, vuln.value.severity),
))
const harm = computed(() => harmOf(vuln.value.cwe))
const urgency = computed(() => {
  if (vuln.value.malicious) return 'This is malware, not a mistake in a real program. Act now.'
  if (vuln.value.kev) return 'Attackers are already using this. Fix it first.'
  const by = rated.value ? 'Athena rated it for this device.' : 'That is the public rating. Athena has not checked how much it matters on this device.'
  return by
})
const action = computed(() => {
  if (vuln.value.malicious) return 'Remove this program, then change any passwords used on the device.'
  return props.data.fixed_version
    ? `Update ${props.data.component.name} to version ${props.data.fixed_version} or newer.`
    : 'There is no update yet. Athena will show one here when it is published.'
})
</script>

<template>
  <dl class="plain card">
    <div>
      <dt>What to do</dt>
      <dd>
        <strong><UntrustedText :text="action" /></strong>
        <span v-if="!vuln.malicious && data.fixed_version">
          It is a {{ kindLabel(data.component.ecosystem) }}. {{ kindAdvice(data.component.ecosystem) }}
        </span>
        <NuxtLink v-if="!vuln.malicious" class="rest" :to="{ path: '/findings', query: { program: programKey(data.component) } }">
          See every problem in <UntrustedText :text="data.component.name" />
        </NuxtLink>
      </dd>
    </div>
    <div v-if="harm && !vuln.malicious">
      <dt>What could happen</dt>
      <dd><span>{{ harm }}.</span></dd>
    </div>
    <div>
      <dt>How serious</dt>
      <dd><LevelChip v-if="!vuln.malicious" :level="level" /><span>{{ urgency }}</span></dd>
    </div>
    <div>
      <dt>Where it is</dt>
      <dd>
        <span><UntrustedText :text="`${data.component.name} ${data.component.version}`" /> on
          <NuxtLink :to="`/assets/${data.asset.id}`"><UntrustedText :text="data.asset.display_name" /></NuxtLink></span>
      </dd>
    </div>
  </dl>
</template>

<style scoped>
.plain { margin: 0 0 1rem; padding: .4rem 1.4rem; max-width: 56rem; }
.plain > div { display: grid; grid-template-columns: 8rem minmax(0, 1fr); gap: 1rem; padding: 1rem 0; }
.plain > div + div { border-top: 1px solid var(--rule); }
dt { color: var(--ink-2); font-size: var(--fs-md); }
dd { margin: 0; display: flex; flex-direction: column; align-items: flex-start; gap: .25rem; overflow-wrap: anywhere; max-width: 65ch; }
dd strong { font-size: var(--fs-lg); font-weight: 640; line-height: 1.35; }
.rest { font-size: var(--fs-md); color: var(--ink); }
dd > span { font-size: var(--fs-md); }
@media (max-width: 560px) { .plain > div { grid-template-columns: 1fr; gap: .25rem; } }
</style>
