<script setup lang="ts">
const { data: me } = await useMe()
const route = useRoute()

// The simple list always holds problems without an update, so its count does too.
const details = useDetails()
const { data: nav } = await useAsyncData('shell-nav', async () => {
  const [findings, coverage, audit] = await Promise.all([
    api<any>(`findings?limit=1${details.value ? '' : '&include_no_fix=true'}`).catch(() => null),
    api<any>('coverage').catch(() => null),
    api<{ intact: boolean }>('audit/verify').catch(() => null),
  ])
  return { findings, coverage, audit }
}, { watch: [details] })

const { data: intel } = await useAsyncData('shell-intel', () =>
  api<any>('intel/sources').catch(() => null),
)

const connected = useEventStatus()

const { data: fleet, refresh: refreshFleet } = await useAsyncData('shell-fleet', async () => {
  const res = await api<{ summary?: unknown }>('nodes?status=offline').catch(() => null)
  return parseSummary(res?.summary)
})
useEvents(['nodes'], refreshFleet)
const fleetDegradation = computed(() => degradation(fleet.value ?? null))

const runtime = useRuntimeConfig()
useState<string>('node-core-url', () =>
  import.meta.server ? nodeCoreUrl(String(runtime.nodeCoreUrl ?? '')) : '',
)

const { data: approvals, refresh: refreshApprovals } = await useAsyncData('shell-approvals', () =>
  api<{ proposals: unknown[] }>('approvals/proposals', { query: { state: 'ready' } })
    .then(r => r.proposals.length).catch(() => null),
)

interface Mark { count?: number | null; alert?: number | null; note: string }
const marks = computed<Record<string, Mark>>(() => ({
  '/findings': { count: nav.value?.findings?.group_count, note: 'in the list' },
  '/assets': { count: nav.value?.coverage?.assets_total, note: 'known' },
  '/nodes': { alert: silentNodeCount(fleet.value ?? null) || null, note: 'not reporting' },
  '/approvals': { alert: approvals.value || null, note: 'waiting for approval' },
}))
const main = computed(() => MAIN.map(i => ({ ...i, mark: marks.value[i.to] })))
const advanced = computed(() =>
  advancedGroups(showsAdminNav(me.value)).map(g => ({
    ...g, items: g.items.map(i => ({ ...i, mark: marks.value[i.to] })),
  })),
)
const inAdvanced = computed(() => advanced.value.some(g => g.items.some(i => isCurrent(i, route.path))))
const advancedOpen = useState('nav-advanced', () => inAdvanced.value)
watch(inAdvanced, (on) => { if (on) advancedOpen.value = true })

const menuOpen = ref(false)
const menuButton = ref<HTMLButtonElement | null>(null)
watch(() => route.path, (to, from) => {
  menuOpen.value = false
  if (to.startsWith('/approvals') || from.startsWith('/approvals')) refreshApprovals()
})
function closeMenu() {
  if (!menuOpen.value) return
  menuOpen.value = false
  menuButton.value?.focus()
}

const paletteOpen = ref(false)
const isMac = ref(true)
onMounted(() => {
  isMac.value = /Mac|iPhone|iPad/.test(navigator.platform)
  const onKey = (e: KeyboardEvent) => {
    if ((isMac.value ? e.metaKey : e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault()
      paletteOpen.value = !paletteOpen.value
      return
    }
    const t = e.target as HTMLElement | null
    const typing = t && (
      t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT'
      || t.isContentEditable
    )
    if (e.key === '/' && !typing && !paletteOpen.value) {
      e.preventDefault()
      paletteOpen.value = true
    }
  }
  window.addEventListener('keydown', onKey)
  onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
})

const intelState = computed(() => intelSummary(intel.value))

const audit = computed<'intact' | 'broken' | 'unknown'>(() =>
  nav.value?.audit == null ? 'unknown' : nav.value.audit.intact ? 'intact' : 'broken',
)

async function logout() {
  await api('auth/logout', { method: 'POST' })
  await navigateTo('/login')
}
</script>

<template>
  <div class="shell">
    <a class="skip" href="#main">Skip to content</a>
    <nav class="rail" :class="{ open: menuOpen }" aria-label="Primary" @keydown.esc="closeMenu">
      <NuxtLink to="/" class="brand">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor"
             stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M12 3l7 3v5.5c0 4.2-2.9 7.8-7 9.5-4.1-1.7-7-5.3-7-9.5V6l7-3z" />
          <path d="M9.5 12.2l1.9 1.9 3.6-4" />
        </svg>
        <span>{{ $config.public.appName }}</span>
      </NuxtLink>

      <button class="search" aria-label="Search and commands" aria-keyshortcuts="Meta+K Control+K"
              @click="paletteOpen = true">
        <NavGlyph name="search" />
        <span class="navlabel">Search</span>
        <kbd>{{ isMac ? '⌘' : 'Ctrl' }} K</kbd>
      </button>

      <button ref="menuButton" class="menu" :aria-expanded="menuOpen" aria-controls="nav-groups"
              @click="menuOpen = !menuOpen">
        <NavGlyph name="menu" /> {{ menuOpen ? 'Close' : 'Menu' }}
      </button>

      <div id="nav-groups" class="navgroups">
        <ul class="navlist main-list">
          <NavItem v-for="item in main" :key="item.to" :item="item" :current="isCurrent(item, route.path)" />
        </ul>

        <button class="advanced" type="button" :aria-expanded="advancedOpen" aria-controls="nav-advanced"
                @click="advancedOpen = !advancedOpen">
          <NavGlyph name="advanced" /><span class="navlabel">Advanced</span>
          <svg class="chev" :class="{ up: advancedOpen }" width="12" height="12" viewBox="0 0 24 24" fill="none"
               stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"
               aria-hidden="true"><path d="M9 5.5l6.5 6.5L9 18.5" /></svg>
        </button>
        <div v-show="advancedOpen" id="nav-advanced" class="advanced-groups">
          <div v-for="g in advanced" :key="g.label" class="navgroup">
            <h2 :id="`nav-${g.label}`">{{ g.label }}</h2>
            <ul class="navlist" :aria-labelledby="`nav-${g.label}`">
              <NavItem v-for="item in g.items" :key="item.to" :item="item" :current="isCurrent(item, route.path)" />
            </ul>
          </div>
        </div>
      </div>

      <div class="railfoot">
        <NotificationBell />

        <NuxtLink v-if="advancedOpen || intelState.warn" to="/intel" class="status intel" :class="{ warn: intelState.warn }">
          <span class="dot" :class="intelState.warn ? 'down' : 'live'" />
          Known-problem lists: {{ intelState.text }}
        </NuxtLink>
        <NuxtLink v-if="advancedOpen || audit === 'broken'" to="/activity" class="status audit" :class="audit">
          <span class="dot" :class="audit === 'intact' ? 'live' : audit === 'broken' ? 'broken' : 'idle hatch'" />
          Audit chain {{ audit === 'intact' ? 'intact' : audit === 'broken' ? 'BROKEN' : 'not verified' }}
        </NuxtLink>
        <div class="status conn" :class="{ warn: connected === false }" role="status">
          <span class="dot" :class="connected ? 'live' : connected === false ? 'down' : 'idle hatch'" />
          {{ connected ? 'Live' : connected === false ? 'Reconnecting' : 'Connecting' }}
        </div>
        <div class="who">
          <span class="avatar">{{ (me?.email || '?').charAt(0).toUpperCase() }}</span>
          <NuxtLink to="/account" class="email" :title="`${me?.email ?? ''}: account security`">{{ me?.email }}</NuxtLink>
          <button class="signout" title="Sign out" aria-label="Sign out" @click="logout">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M14.5 16.5L19 12l-4.5-4.5" /><path d="M19 12H9" />
              <path d="M12 4.5H6.5A1.5 1.5 0 005 6v12a1.5 1.5 0 001.5 1.5H12" />
            </svg>
          </button>
        </div>
      </div>
    </nav>

    <main id="main" class="main" tabindex="-1">
      <HaltBanner v-if="me" :can-administer="showsAdminNav(me)" :mfa-enabled="!!me.mfa_enabled" />
      <DegradationBanner
        v-if="me && fleetDegradation"
        :text="fleetDegradation.text" :to="fleetDegradation.to" action="See devices"
      />
      <slot />
    </main>
    <CommandPalette v-model:open="paletteOpen" />
  </div>
</template>

<style scoped>
.shell { display: flex; min-height: 100vh; background: var(--plane); }
.rail {
  width: 216px; flex-shrink: 0; border-right: 1px solid var(--rule);
  background: var(--surface); display: flex; flex-direction: column;
  padding: 1.1rem .75rem .9rem; gap: 1rem; position: sticky; top: 0; height: 100vh;
}
.brand {
  display: flex; align-items: center; gap: .55rem; padding: 0 .5rem;
  font-weight: 640; letter-spacing: -0.01em; color: var(--ink); text-decoration: none;
}
.search {
  display: flex; align-items: center; gap: .6rem; padding: .4rem .62rem; margin: 0;
  border: 1px solid var(--rule); border-radius: 7px; background: var(--plane); color: var(--ink-muted);
  font-size: .82rem; font-weight: 400; cursor: pointer; text-align: left;
}
.search:hover { color: var(--ink); border-color: var(--ink-muted); }
.search kbd { font: 600 .62rem ui-monospace, SFMono-Regular, Menlo, monospace; border: 1px solid var(--rule);
              border-radius: 4px; padding: 0 .25rem; background: var(--surface); }
.menu { display: none; }
.navgroups { flex: 1 1 auto; min-height: 0; overflow-y: auto; scrollbar-width: thin;
             margin: 0 -.35rem; padding: 0 .35rem; }
.navgroup + .navgroup { margin-top: .9rem; }
.navgroup h2 { margin: 0 0 .15rem; padding: 0 .62rem; font-size: .75rem; font-weight: 500;
               letter-spacing: 0; text-transform: none; color: var(--ink-muted); }
.navlist { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 1px; }
.navlabel { flex-grow: 1; }
.advanced { display: flex; align-items: center; gap: .6rem; width: 100%; margin: .9rem 0 .5rem; padding: .34rem .62rem;
            border: 0; border-radius: 7px; background: transparent; color: var(--ink-2); font-size: .87rem;
            font-weight: 400; text-align: left; }
.advanced:hover { background: var(--plane); color: var(--ink); }
.chev { color: var(--ink-muted); transition: transform .15s ease-out; }
.chev.up { transform: rotate(90deg); }
@media (prefers-reduced-motion: reduce) { .chev { transition: none; } }
.railfoot {
  margin-top: auto; border-top: 1px solid var(--rule); padding-top: .8rem;
  display: flex; flex-direction: column; gap: .45rem;
}
.status {
  display: flex; align-items: center; gap: .45rem; padding: 0 .5rem;
  font-size: .74rem; color: var(--ink-muted); text-decoration: none;
}
.status.warn { color: var(--warn-ink); font-weight: 500; }
.who { display: flex; align-items: center; gap: .45rem; margin-top: .4rem; padding: 0 .5rem; }
.avatar {
  width: 22px; height: 22px; border-radius: 50%; background: var(--plane);
  border: 1px solid var(--rule); display: flex; align-items: center;
  justify-content: center; font-size: .65rem; font-weight: 640; flex-shrink: 0;
}
.email {
  font-size: .74rem; color: var(--ink-2); overflow: hidden;
  text-overflow: ellipsis; white-space: nowrap; flex-grow: 1; text-decoration: none;
}
.email:hover { color: var(--ink); text-decoration: underline; }
.signout {
  background: none; border: 0; padding: .15rem; margin: 0; line-height: 0;
  color: var(--ink-muted); cursor: pointer; border-radius: 5px; flex-shrink: 0;
}
.signout:hover { color: var(--ink); background: var(--plane); }
.main { flex-grow: 1; min-width: 0; }
.main:focus { outline: none; }
.dot.broken { background: var(--bad); }
.dot.idle { border: 1px dashed var(--line-strong); background-color: transparent; }
.status.audit.broken { color: var(--ink); font-weight: 600; }

@media (max-width: 860px) {
  .shell { flex-direction: column; }
  .rail {
    width: auto; height: auto; position: relative; z-index: 30; flex-flow: row wrap;
    align-items: center; gap: .5rem; padding: .6rem 1rem;
    border-right: 0; border-bottom: 1px solid var(--rule);
  }
  .brand { margin-right: auto; padding: 0; min-height: 2.75rem; }
  .search, .menu { min-height: 2.75rem; padding: 0 .8rem; }
  .search .navlabel, .search kbd { display: none; }
  .menu {
    display: inline-flex; align-items: center; gap: .5rem; border: 1px solid var(--rule);
    border-radius: 7px; background: transparent; color: var(--ink); font-size: .87rem;
  }
  .railfoot { display: contents; }
  .navgroups { order: 1; display: none; flex: 1 0 100%; margin: 0; padding: 0; overflow: visible; }
  .status, .who { order: 2; display: none; flex-basis: 100%; padding: 0; }
  .rail.open .navgroups { display: block; padding: .8rem 0; border-top: 1px solid var(--rule); }
  .advanced-groups { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem .5rem; }
  .rail.open .status, .rail.open .who { display: flex; }
  .rail.open .who { min-height: 2.75rem; }
  .signout { min-width: 2.75rem; min-height: 2.75rem; }
  .navgroup + .navgroup { margin-top: 0; }
  .navgroup h2 { padding-left: .3rem; }
  .advanced { padding-left: .3rem; min-height: 2.75rem; }
  .status.warn, .status.audit.broken { display: flex; }
}
</style>
