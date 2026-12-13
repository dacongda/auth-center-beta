<script lang="ts" setup>
import { useProgress } from '@/composables/use-progress';

/** 顶部 2px 进度条：路由切换反馈 */
const { percent, visible } = useProgress();
</script>

<template>
  <div v-show="visible" class="top-progress">
    <div class="top-progress__bar" :style="{ width: `${percent}%` }"></div>
  </div>
</template>

<style lang="scss" scoped>
.top-progress {
  position: fixed;
  z-index: 2000;
  top: 0;
  right: 0;
  left: 0;
  height: 2px;
  pointer-events: none;
}

.top-progress__bar {
  height: 100%;
  background-color: var(--n-color, #1890ff);
  background: linear-gradient(90deg, #60a5fa, #2563eb);
  transition: width 0.18s ease;
}
</style>
