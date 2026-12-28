<script setup lang="ts">
defineProps<{ steps: Step[]; title?: string; quiet?: boolean }>()
</script>

<template>
  <section v-if="steps.length" class="steps" aria-labelledby="steps-title">
    <h2 id="steps-title">{{ title || 'Next steps' }}</h2>
    <ol>
      <li v-for="(s, i) in steps" :key="s.id">
        <div class="text">
          <strong>{{ s.title }}</strong>
          <span>{{ s.why }}</span>
        </div>
        <NuxtLink :to="s.to" class="btn" :class="{ primary: i === 0 && !quiet }">{{ s.action }}</NuxtLink>
      </li>
    </ol>
  </section>
</template>

<style scoped>
.steps { border: 1px solid var(--rule); border-radius: 9px; background: var(--surface); margin-bottom: 1.4rem; }
h2 { margin: 0; padding: .8rem .95rem .55rem; font-size: .87rem; font-weight: 640;
     letter-spacing: 0; text-transform: none; color: var(--ink); }
ol { list-style: none; margin: 0; padding: 0; }
li { display: flex; align-items: center; justify-content: space-between; gap: 1rem;
     padding: .65rem .95rem; border-top: 1px solid var(--rule); }
.text { display: flex; flex-direction: column; gap: .1rem; min-width: 0; max-width: 75ch; }
strong { font-size: .87rem; font-weight: 600; }
.text span { font-size: .8rem; line-height: 1.5; color: var(--ink-2); }
.btn { flex-shrink: 0; min-width: 8.6rem; }
@media (max-width: 560px) {
  li { flex-direction: column; align-items: stretch; gap: .6rem; }
  .btn { min-height: 2.6rem; }
}
</style>
