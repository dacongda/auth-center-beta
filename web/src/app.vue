<script lang="ts" setup>
import { computed, watch } from 'vue';
import { useRoute } from 'vue-router';

import { dateEnUS, dateZhCN, darkTheme, enUS, lightTheme, NConfigProvider, NDialogProvider, NMessageProvider, NNotificationProvider, zhCN } from 'naive-ui';

import ToastBridge from '@/components/ToastBridge.vue';
import TopProgress from '@/components/TopProgress.vue';
import { i18n } from '@/locales';
import { updateDocumentTitle } from '@/router/guard';
import { usePreferencesStore } from '@/stores/preferences';

defineOptions({ name: 'App' });

const preferences = usePreferencesStore();
const route = useRoute();

const naiveTheme = computed(() => (preferences.isDark ? darkTheme : lightTheme));
const naiveLocale = computed(() =>
  i18n.global.locale.value === 'zh-CN' ? zhCN : enUS,
);
const naiveDateLocale = computed(() =>
  i18n.global.locale.value === 'zh-CN' ? dateZhCN : dateEnUS,
);

// 切换语言时同步刷新标题（路由守卫只在导航时更新）
watch(
  () => i18n.global.locale.value,
  () => updateDocumentTitle(route),
);
</script>

<template>
  <NConfigProvider
    class="h-full"
    :date-locale="naiveDateLocale"
    :locale="naiveLocale"
    :theme="naiveTheme"
    :theme-overrides="preferences.themeOverrides"
  >
    <NMessageProvider>
      <NNotificationProvider>
        <NDialogProvider>
          <ToastBridge>
            <TopProgress />
            <RouterView />
          </ToastBridge>
        </NDialogProvider>
      </NNotificationProvider>
    </NMessageProvider>
  </NConfigProvider>
</template>
