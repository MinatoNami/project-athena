<script setup lang="ts">
defineProps<{ name: string }>()
</script>

<template>
  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor"
       stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"
       class="glyph" aria-hidden="true">
    <template v-if="name === 'home'">
      <path d="M4.5 11.2L12 4.8l7.5 6.4" /><path d="M6.5 9.8v9.4h11V9.8" />
    </template>
    <template v-else-if="name === 'advanced'">
      <path d="M4.5 8h8M17.5 8h2M4.5 16h2M11.5 16h8" /><circle cx="15" cy="8" r="2.3" /><circle cx="9" cy="16" r="2.3" />
    </template>
    <template v-else-if="name === 'today'">
      <circle cx="12" cy="12" r="8.2" /><path d="M12 7.6V12l2.9 1.7" />
    </template>
    <template v-else-if="name === 'findings'">
      <path d="M4.5 5.5h15M4.5 12h15M4.5 18.5h15" />
    </template>
    <template v-else-if="name === 'assets'">
      <rect x="4.2" y="4.2" width="6.4" height="6.4" rx="1.4" />
      <rect x="13.4" y="4.2" width="6.4" height="6.4" rx="1.4" />
      <rect x="4.2" y="13.4" width="6.4" height="6.4" rx="1.4" />
      <rect x="13.4" y="13.4" width="6.4" height="6.4" rx="1.4" />
    </template>
    <template v-else-if="name === 'nodes'">
      <rect x="4.2" y="4.5" width="15.6" height="6" rx="1.4" />
      <rect x="4.2" y="13.5" width="15.6" height="6" rx="1.4" />
      <path d="M7.5 7.5h.01M7.5 16.5h.01" />
    </template>
    <template v-else-if="name === 'metrics'">
      <path d="M4.5 19.5V10" /><path d="M10.2 19.5V4.5" />
      <path d="M15.8 19.5v-6" /><path d="M21 19.5V8" />
    </template>
    <template v-else-if="name === 'activity'">
      <path d="M3.5 12h4l2.5-6 4 12 2.5-6h4" />
    </template>
    <template v-else-if="name === 'code'">
      <rect x="5" y="10.5" width="14" height="9.5" rx="1.8" />
      <path d="M8.2 10.5V7.8a3.8 3.8 0 017.6 0v2.7" />
    </template>
    <template v-else-if="name === 'ai'">
      <rect x="6" y="6" width="12" height="12" rx="2" /><path d="M10 10h4v4h-4z" />
      <path d="M9.5 3.5V6M14.5 3.5V6M9.5 18v2.5M14.5 18v2.5M3.5 9.5H6M3.5 14.5H6M18 9.5h2.5M18 14.5h2.5" />
    </template>
    <template v-else-if="name === 'kinds'">
      <path d="M12 3.8l7 2.8v5.1c0 4.3-3 7.3-7 8.5-4-1.2-7-4.2-7-8.5V6.6z" />
      <path d="M12 8.6v4.2" /><circle cx="12" cy="15.6" r=".6" />
    </template>
    <template v-else-if="name === 'intel'">
      <path d="M4 18.5a8.5 8.5 0 0116 0" /><path d="M7.5 18.5a4.5 4.5 0 019 0" />
      <circle cx="12" cy="18.5" r="1" />
    </template>
    <template v-else-if="name === 'approvals'">
      <path d="M12 3.8l7 2.6v5.2c0 4.3-2.9 7.6-7 8.8-4.1-1.2-7-4.5-7-8.8V6.4z" /><path d="M8.8 12.2l2.3 2.3 4.2-4.5" />
    </template>
    <template v-else-if="name === 'changes'">
      <path d="M4.5 8h13l-3.2-3.2" /><path d="M19.5 16h-13l3.2 3.2" />
    </template>
    <template v-else-if="name === 'users'">
      <circle cx="9" cy="8.5" r="3.2" /><path d="M3.5 19.5a5.5 5.5 0 0111 0" />
      <path d="M15.5 5.6a3.2 3.2 0 010 5.8" /><path d="M17.5 14.4a5.5 5.5 0 013 5.1" />
    </template>
    <template v-else-if="name === 'playbooks'">
      <path d="M6 4.5h12v15H6z" /><path d="M9.2 9l1.2 1.2 2-2.2M9.2 14.6l1.2 1.2 2-2.2M15 9.6h.6M15 15.2h.6" />
    </template>
    <template v-else-if="name === 'coverage'">
      <circle cx="12" cy="12" r="8.2" /><path d="M12 3.8V12l5.8 5.8" />
    </template>
    <template v-else-if="name === 'reports'">
      <path d="M6.5 3.8h7.6l3.4 3.4v13h-11z" /><path d="M9.5 11.5h5M9.5 15.5h5" />
    </template>
    <template v-else-if="name === 'channels'">
      <path d="M4.5 10v4l10 4.5v-13z" /><path d="M18 9.2a4 4 0 010 5.6" />
    </template>
    <template v-else-if="name === 'menu'">
      <path d="M4.5 7h15M4.5 12h15M4.5 17h15" />
    </template>
    <template v-else-if="name === 'search'">
      <circle cx="11" cy="11" r="6.5" /><path d="M16 16l4.5 4.5" />
    </template>
  </svg>
</template>

<style scoped>
.glyph { flex-shrink: 0; color: var(--ink-muted); }
.navitem.on .glyph { color: var(--ink); }
</style>
