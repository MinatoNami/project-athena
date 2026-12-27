<script setup lang="ts">
const details = useDetails()
</script>

<template>
  <button class="btn" type="button" :aria-pressed="!!details" @click="details = !details">
    {{ details ? 'Hide technical details' : 'Show technical details' }}
  </button>
</template>
