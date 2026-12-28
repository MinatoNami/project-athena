<script setup lang="ts">
const remembered = useDetails()
/** Only for a page where something besides the remembered choice can open the details. */
const model = defineModel<boolean | undefined>({ default: undefined })
const shown = computed(() => !!(model.value ?? remembered.value))
function toggle() {
  if (model.value === undefined) remembered.value = !shown.value
  else model.value = !shown.value
}
</script>

<template>
  <button class="btn" type="button" :aria-pressed="shown" @click="toggle">
    {{ shown ? 'Hide technical details' : 'Show technical details' }}
  </button>
</template>
