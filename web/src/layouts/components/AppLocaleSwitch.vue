<script lang="ts" setup>
import { computed } from 'vue';

import { NButton, NDropdown, NTooltip } from 'naive-ui';

import AppIcon from '@/components/AppIcon.vue';
import { SUPPORTED_LOCALES } from '@/locales';
import { usePreferencesStore } from '@/stores/preferences';

import type { LocaleType } from '@/stores/preferences';

/** 中英文切换（框架层文案） */
const preferences = usePreferencesStore();

const options = computed(() =>
  SUPPORTED_LOCALES.map((item) => ({
    key: item.value,
    label: item.label,
  })),
);

/** 提示当前语言名（用母语写法，不随界面语言变化） */
const currentLabel = computed(
  () =>
    SUPPORTED_LOCALES.find((item) => item.value === preferences.state.app.locale)
      ?.label ?? preferences.state.app.locale,
);

function onSelect(key: string) {
  preferences.setLocale(key as LocaleType);
}
</script>

<template>
  <NTooltip>
    <template #trigger>
      <NDropdown :options="options" trigger="click" @select="onSelect">
        <NButton quaternary circle size="small">
          <template #icon>
            <AppIcon icon="globe" :size="17" />
          </template>
        </NButton>
      </NDropdown>
    </template>
    {{ currentLabel }}
  </NTooltip>
</template>
