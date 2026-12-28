<script setup lang="ts">
defineProps<{ level: Level }>()
</script>

<template>
  <span class="level"><span class="swatch" :class="`lvl-${level}`" />{{ LEVEL_LABEL[level] }}</span>
</template>

<style scoped>
.level { display: inline-flex; align-items: center; gap: .4rem; font-size: var(--fs-sm); white-space: nowrap; }
</style>
