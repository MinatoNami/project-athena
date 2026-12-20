<script setup lang="ts">
useHead({ title: 'Nodes' })
const { data: me } = await useMe()
if (!me.value) await navigateTo('/login')

const { data, refresh } = await useAsyncData('nodes', () => api<{ nodes: any[] }>('nodes'))
useEvents(['assets'], refresh)
const nodes = computed(() => data.value?.nodes ?? [])
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">
        <h1>Nodes</h1>
        <p>
          Hosts running the read-only Athena agent. Each one reports its processes, services,
          watched files, binaries and sign-in events; open a node to see what it last reported.
        </p>
      </div>
    </div>

    <div class="card">
      <table>
        <thead>
          <tr><th>node</th><th>platform</th><th>agent</th><th>last seen</th><th>state</th></tr>
        </thead>
        <tbody>
          <tr v-for="n in nodes" :key="n.id">
            <td><NuxtLink :to="`/nodes/${n.id}`"><UntrustedText :text="n.display_name" /></NuxtLink></td>
            <td class="muted"><UntrustedText :text="[n.platform, n.arch].filter(Boolean).join(' / ') || '—'" /></td>
            <td class="mono"><UntrustedText :text="n.agent_version || '—'" /></td>
            <td class="muted">
              {{ n.last_seen_at ? new Date(n.last_seen_at).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : 'never' }}
            </td>
            <td>
              <span v-if="n.revoked" class="tag bad">revoked</span>
              <span v-else-if="n.offline" class="tag warn">offline</span>
              <span v-else class="tag good">reporting</span>
            </td>
          </tr>
          <tr v-if="!nodes.length">
            <td colspan="5" class="muted">No node is enrolled yet.</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<style scoped>
.card { margin: 0; padding: .7rem .85rem .75rem; }
.tag { font-size: .7rem; font-weight: 600; }
.good { color: var(--good-ink); }
.warn { color: var(--warn-ink); }
.bad { color: var(--crit); }
</style>
