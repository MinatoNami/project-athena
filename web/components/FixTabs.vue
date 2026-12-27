<script setup lang="ts">
const route = useRoute()
const TABS = [
  { to: '/approvals', label: 'Waiting for you' },
  { to: '/changes', label: 'Already made' },
]
</script>

<template>
  <nav class="fixtabs" aria-label="Fixes">
    <NuxtLink v-for="t in TABS" :key="t.to" :to="t.to" :class="{ on: route.path === t.to }"
              :aria-current="route.path === t.to ? 'page' : undefined">{{ t.label }}</NuxtLink>
  </nav>
</template>

<style scoped>
.fixtabs { display: flex; gap: .35rem; margin-bottom: 1rem; }
a { padding: .4rem .8rem; border-radius: var(--r-md); border: 1px solid transparent; color: var(--ink-2);
    font-size: var(--fs-md); text-decoration: none; }
a:hover { color: var(--ink); background: var(--surface); }
a.on { background: var(--surface); border-color: var(--rule); color: var(--ink); font-weight: 600; }
</style>
