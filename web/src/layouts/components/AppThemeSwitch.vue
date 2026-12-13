<script lang="ts" setup>
import { computed } from 'vue';

import { NButton, NTooltip } from 'naive-ui';

import AppIcon from '@/components/AppIcon.vue';
import { t } from '@/locales';
import { usePreferencesStore } from '@/stores/preferences';

/** 明暗主题切换 */
const preferences = usePreferencesStore();

const label = computed(() =>
  preferences.isDark ? t('ui.lightMode') : t('ui.darkMode'),
);
</script>

<template>
  <NTooltip>
    <template #trigger>
      <NButton quaternary circle size="small" @click="preferences.toggleDark()">
        <template #icon>
          <AppIcon :icon="preferences.isDark ? 'sun' : 'moon'" :size="17" />
        </template>
      </NButton>
    </template>
    {{ label }}
  </NTooltip>
</template>
