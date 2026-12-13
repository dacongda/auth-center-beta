<script lang="ts" setup>
import { computed } from 'vue';
import { useRoute } from 'vue-router';

import { t } from '@/locales';
import { usePreferencesStore } from '@/stores/preferences';

/** 面包屑：由 route.matched 的 meta.title 推导 */
const route = useRoute();
const preferences = usePreferencesStore();

const items = computed(() => {
  const list: { path?: string; title: string }[] = [];
  for (const matched of route.matched) {
    const title = matched.meta?.title;
    if (!title) continue;
    list.push({
      path: matched.path.includes(':') ? undefined : matched.path,
      title: t(String(title)),
    });
  }
  return list;
});

const homePath = computed(() => preferences.state.app.defaultHomePath);
</script>

<template>
  <nav
    v-if="items.length > 0"
    :aria-label="t('ui.breadcrumbAria')"
    class="app-breadcrumb"
  >
    <RouterLink class="app-breadcrumb__link" :to="homePath">
      {{ t('ui.breadcrumbHome') }}
    </RouterLink>
    <template v-for="(item, index) in items" :key="`${item.title}-${index}`">
      <span class="app-breadcrumb__sep">/</span>
      <RouterLink
        v-if="item.path && index < items.length - 1"
        class="app-breadcrumb__link"
        :to="item.path"
      >
        {{ item.title }}
      </RouterLink>
      <span v-else class="app-breadcrumb__current">{{ item.title }}</span>
    </template>
  </nav>
</template>

<style lang="scss" scoped>
.app-breadcrumb {
  display: flex;
  overflow: hidden;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  white-space: nowrap;
}

.app-breadcrumb__link {
  color: var(--app-text-muted);
  transition: color 0.15s ease;

  &:hover {
    color: var(--app-text);
  }
}

.app-breadcrumb__sep {
  color: var(--app-border-strong);
}

.app-breadcrumb__current {
  overflow: hidden;
  color: var(--app-text);
  text-overflow: ellipsis;
}
</style>
