<script lang="ts" setup>
import { computed } from 'vue';

import { Icon } from '@iconify/vue';

import { ICONS } from './icons';

/**
 * 图标组件：优先使用内置离线图标（stroke 描边、24×24），
 * 名字不在内置表里时回退到 @iconify/vue（支持 `lucide:database` 这类写法）。
 */
const props = withDefaults(
  defineProps<{
    color?: string;
    icon?: null | string;
    size?: number;
    strokeWidth?: number;
  }>(),
  {
    color: undefined,
    icon: undefined,
    size: 16,
    strokeWidth: 1.8,
  },
);

const body = computed(() => (props.icon ? ICONS[props.icon] : undefined));
</script>

<template>
  <svg
    v-if="body"
    :height="size"
    :stroke-width="strokeWidth"
    :width="size"
    fill="none"
    stroke="currentColor"
    stroke-linecap="round"
    stroke-linejoin="round"
    viewBox="0 0 24 24"
    :style="color ? { color } : undefined"
    aria-hidden="true"
    v-html="body"
  />
  <Icon v-else-if="icon" :color="color" :height="size" :icon="icon" :width="size" />
</template>
