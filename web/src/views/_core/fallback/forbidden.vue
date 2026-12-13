<script lang="ts" setup>
import { NButton, NResult } from 'naive-ui';

import { t } from '@/locales';
import { usePreferencesStore } from '@/stores/preferences';

/** 403：无权限（保留主布局，用户仍可切换到有权限的模块） */
const preferences = usePreferencesStore();
</script>

<template>
  <div class="forbidden">
    <NResult
      status="403"
      :description="t('fallback.forbiddenDesc')"
      :title="t('fallback.forbidden')"
    >
      <template #footer>
        <NButton type="primary" @click="$router.push(preferences.state.app.defaultHomePath)">
          {{ t('common.back') }}
        </NButton>
      </template>
    </NResult>
  </div>
</template>

<style lang="scss" scoped>
.forbidden {
  display: flex;
  min-height: 60vh;
  align-items: center;
  justify-content: center;
}
</style>
