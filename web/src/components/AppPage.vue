<script lang="ts" setup>
/**
 * 页面壳：标题区（含右侧操作槽）+ 内容区 + 底部槽。
 * autoContentHeight 时内容区撑满剩余高度，便于内部表格/分栏自适应。
 */
withDefaults(
  defineProps<{
    autoContentHeight?: boolean;
    contentClass?: string;
    description?: string;
    title?: string;
  }>(),
  {
    autoContentHeight: false,
    contentClass: '',
    description: '',
    title: '',
  },
);
</script>

<template>
  <section class="app-page" :class="{ 'app-page--fill': autoContentHeight }">
    <header
      v-if="title || description || $slots.title || $slots.description || $slots.extra"
      class="app-page__header"
    >
      <div class="app-page__heading">
        <slot name="title">
          <h1 v-if="title" class="app-page__title">{{ title }}</h1>
        </slot>
        <slot name="description">
          <p v-if="description" class="app-page__desc">{{ description }}</p>
        </slot>
      </div>
      <div v-if="$slots.extra" class="app-page__extra">
        <slot name="extra" />
      </div>
    </header>

    <div class="app-page__content" :class="contentClass">
      <slot />
    </div>

    <footer v-if="$slots.footer" class="app-page__footer">
      <slot name="footer" />
    </footer>
  </section>
</template>

<style lang="scss" scoped>
.app-page {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-height: 100%;

  &--fill {
    height: 100%;
  }
}

.app-page__header {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 16px;
  padding: 4px 2px 12px;
  border-bottom: 1px solid var(--app-border);
}

.app-page__heading {
  min-width: 0;
}

.app-page__title {
  margin: 0;
  color: var(--app-text);
  font-size: 17px;
  font-weight: 600;
  line-height: 1.4;
}

.app-page__desc {
  margin: 4px 0 0;
  color: var(--app-text-muted);
  font-size: 12px;
}

.app-page__extra {
  flex-shrink: 0;
}

.app-page__content {
  min-height: 0;
  flex: 1;
}

.app-page__footer {
  padding-top: 8px;
  border-top: 1px solid var(--app-border);
}
</style>
