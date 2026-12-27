<script setup lang="ts">
defineProps<{
  item: NavEntry & { mark?: { count?: number | null; alert?: number | null; note: string } }
  current: boolean
}>()
</script>

<template>
  <li>
    <NuxtLink :to="item.to" class="navitem" :class="{ on: current }" :aria-current="current ? 'page' : undefined">
      <NavGlyph :name="item.glyph" />
      <span class="navlabel">{{ item.label }}</span>
      <span v-if="item.mark?.alert" class="navalert" :title="`${item.mark.alert} ${item.mark.note}`">
        {{ item.mark.alert.toLocaleString() }}<span class="sr-only"> {{ item.mark.note }}</span>
      </span>
      <span v-else-if="item.mark?.count != null" class="navcount">
        {{ item.mark.count.toLocaleString() }}<span class="sr-only"> {{ item.mark.note }}</span>
      </span>
    </NuxtLink>
  </li>
</template>

<style scoped>
.navitem { display: flex; align-items: center; gap: .6rem; padding: .34rem .62rem; border-radius: 7px;
           color: var(--ink-2); font-size: .87rem; text-decoration: none; }
.navitem:hover { background: var(--plane); color: var(--ink); }
.navitem.on { background: var(--plane); color: var(--ink); font-weight: 560; }
.navlabel { flex-grow: 1; }
.navcount { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .72rem; color: var(--ink-muted); }
.navalert { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .7rem; font-weight: 640;
            color: var(--surface); background: var(--warn-ink); border-radius: 9px; padding: 0 .38rem; line-height: 1.35; }
@media (max-width: 860px) { .navitem { min-height: 2.75rem; padding-left: .3rem; } }
</style>
