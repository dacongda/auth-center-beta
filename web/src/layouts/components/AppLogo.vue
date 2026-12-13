<script lang="ts" setup>
import { usePreferencesStore } from '@/stores/preferences';

/**
 * 品牌标识：只渲染 Logo，不渲染应用名（标题）——品牌信息已经印在 Logo 图形里，
 * 再拼一段文字会出现「HuiPass AuthCenter」这种重复。
 *
 * - 展开：长 Logo（`logoSrc`，通常是宽幅/带字标的版本）；
 * - 收起：短 Logo（`logoMarkSrc`，取品牌 favicon 这类方形标记）；
 *   万一只配了宽幅 Logo，方形框里用 `object-fit: cover` 从左侧裁出标记，
 *   而不是把整张图压扁。
 */
const props = withDefaults(defineProps<{ collapsed?: boolean; height?: number }>(), {
  collapsed: false,
  height: 28,
});

const preferences = usePreferencesStore();
</script>

<template>
  <div class="app-logo" :class="{ 'app-logo--collapsed': props.collapsed }">
    <img
      v-if="!collapsed"
      :src="preferences.logoSrc"
      :style="{ height: `${height}px` }"
      alt="logo"
      class="app-logo__img"
    />
    <img
      v-else
      :src="preferences.logoMarkSrc"
      :style="{ height: `${height}px`, width: `${height}px` }"
      alt="logo"
      class="app-logo__img app-logo__mark"
    />
  </div>
</template>

<style lang="scss" scoped>
.app-logo {
  display: flex;
  min-width: 0;
  align-items: center;
}

.app-logo--collapsed {
  justify-content: center;
}

.app-logo__img {
  flex-shrink: 0;
  object-fit: contain;
}

/* 收起态的方框：短 Logo 是正方形时无裁剪；若退回宽幅 Logo，从左侧裁出标记 */
.app-logo__mark {
  border-radius: 4px;
  object-fit: cover;
  object-position: left center;
}
</style>
