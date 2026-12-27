<script setup lang="ts">
import { loadOptional, parseSources, parseTactics } from '~/utils/telemetryCoverage'

useHead({ title: 'Coverage' })
const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const { data: scan } = await useAsyncData('coverage-scan', () =>
  api<any>('coverage').catch(() => null),
)

const { data: telemetry, refresh } = await useAsyncData('coverage-telemetry', async () => {
  const [sources, detection] = await Promise.all([
    loadOptional(() => api<unknown>('telemetry/sources'), parseSources),
    loadOptional(() => api<unknown>('detection/coverage'), parseTactics),
  ])
  return { sources, detection }
})

useEvents(['assets'], refresh)
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">
        <h1>Coverage</h1>
        <p>What Athena can see, and where it is blind. A blind spot is unknown, never clean.</p>
      </div>
    </div>

    <h2 class="section">Scans</h2>
    <CoveragePanel v-if="scan" :coverage="scan" />
    <StateBlock v-else kind="error" title="Scan coverage could not be read">
      Without it, no asset counts as covered.
    </StateBlock>

    <h2 class="section">Telemetry and detection</h2>
    <TelemetryCoveragePanel
      v-if="telemetry" :sources="telemetry.sources" :detection="telemetry.detection"
    />
  </div>
</template>

<style scoped>
.section { font-size: .9rem; margin: 1rem 0 .5rem; }
</style>
