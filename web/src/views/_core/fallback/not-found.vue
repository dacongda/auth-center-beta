<script lang="ts" setup>
import { NButton, NResult } from 'naive-ui';

import { t } from '@/locales';
import { usePreferencesStore } from '@/stores/preferences';

/** 404：整页兜底，不套主布局 */
const preferences = usePreferencesStore();
</script>

<template>
  <div class="fallback">
    <NResult status="404" :title="t('fallback.notFound')" :description="t('fallback.notFoundDesc')">
      <template #footer>
        <NButton type="primary" @click="$router.push(preferences.state.app.defaultHomePath)">
          {{ t('common.back') }}
        </NButton>
      </template>
    </NResult>
  </div>
</template>

<style lang="scss" scoped>
.fallback {
  display: flex;
  min-height: 100vh;
  align-items: center;
  justify-content: center;
  background-color: var(--app-bg);
}
</style>
