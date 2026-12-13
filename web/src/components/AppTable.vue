<script lang="ts" generic="T extends Record<string, any>" setup>
import type { DataTableColumnKey, DataTableColumns } from 'naive-ui';

import { computed, reactive, ref } from 'vue';
import { useRoute } from 'vue-router';

import { onKeyStroke } from '@vueuse/core';
import { NButton, NCheckbox, NDataTable, NPopover } from 'naive-ui';

import { t, te } from '@/locales';
import { buildTableCsv, canExportColumn, downloadTableCsv, tableCsvFilename } from '@/utils/export-table';

import AppIcon from './AppIcon.vue';

/**
 * 列表容器：标题 + 工具栏 + NDataTable。
 * 列定义与单元格渲染由页面自己用 render 函数完成，这里不做任何 schema 抽象。
 */
const props = withDefaults(
  defineProps<{
    columns: DataTableColumns<T>;
    data: T[];
    loading?: boolean;
    pagination?: false | Record<string, any>;
    rowKey?: (row: T) => string;
    scrollX?: number;
    title?: string;
  }>(),
  {
    loading: false,
    pagination: undefined,
    rowKey: undefined,
    scrollX: undefined,
    title: '',
  },
);

const emit = defineEmits<{ 'update:sorter': [value: any] }>();

const route = useRoute();
const maximized = ref(false);
const columnsOpen = ref(false);
const zoomLabel = computed(() => maximized.value ? t('common.restoreTable') : t('common.maximizeTable'));
onKeyStroke('Escape', (event) => {
  if (event.defaultPrevented || event.isComposing || event.repeat) return;
  if (columnsOpen.value) {
    columnsOpen.value = false;
    return;
  }
  if (!maximized.value) return;
  // Naive UI 的弹窗挂在 body 下，关闭时不一定 preventDefault；一次 Esc 只处理最上层。
  const overlays = document.querySelectorAll('[aria-modal="true"], .n-popconfirm, .n-base-select-menu');
  if (Array.from(overlays).some((node) => node.getClientRects().length)) return;
  maximized.value = false;
});

// 只保存列键，不缓存行数据或译文；操作列始终保留。
const hiddenKeys = reactive(new Set<DataTableColumnKey>());
const resizedWidths = reactive(new Map<DataTableColumnKey, number>());
const tableVersion = ref(0);
const columnOptions = computed(() => props.columns.flatMap((column) => {
  if (!('key' in column) || column.key === 'action' || typeof column.title !== 'string') return [];
  return [{ key: column.key, title: column.title }];
}));
const visibleCount = computed(() => columnOptions.value.filter(({ key }) => !hiddenKeys.has(key)).length);
const visibleColumns = computed<DataTableColumns<T>>(() => props.columns
  .filter((column) => !('key' in column) || !hiddenKeys.has(column.key))
  .map((column) => {
    if (!('key' in column) || column.key === 'action' || 'children' in column) return column;
    return { minWidth: 60, resizable: true, ...column };
  }));
const tableWidth = computed(() => props.scrollX ?? visibleColumns.value.reduce((sum, column) => {
  const resized = 'key' in column ? resizedWidths.get(column.key) : undefined;
  return sum + (resized ?? (Number(column.width ?? column.minWidth) || 120));
}, 0));

function setColumnVisible(key: DataTableColumnKey, show: boolean) {
  if (show) hiddenKeys.delete(key);
  else if (visibleCount.value > 1) hiddenKeys.add(key);
}

function resizeColumn(_requested: number, width: number, column: { key: DataTableColumnKey }) {
  resizedWidths.set(column.key, width);
}

function resetColumns() {
  hiddenKeys.clear();
  resizedWidths.clear();
  // Naive UI 内部还保留拖动后的列宽；重建表格不影响受控分页和外部查询条件。
  tableVersion.value++;
}

const canExport = computed(() => !props.loading && props.data.length > 0
  && visibleColumns.value.some(canExportColumn));

function exportPage() {
  if (!canExport.value) return;
  const { page = 1, pageSize = props.data.length } = props.pagination || {};
  const csv = buildTableCsv(visibleColumns.value, props.data, t, (page - 1) * pageSize);
  const titleKey = route.meta.title;
  const title = titleKey && te(titleKey) ? t(titleKey) : String(route.name ?? props.title);
  downloadTableCsv(csv, tableCsvFilename(title, page));
}

function defaultRowKey(row: T): string {
  return String(row?.id ?? row?.sessionId ?? row?.name ?? JSON.stringify(row));
}
</script>

<template>
  <div class="app-table" :class="{ 'app-table--maximized': maximized }">
    <div class="app-table__header">
      <div class="app-table__title">{{ title }}</div>
      <div class="app-table__actions">
        <slot name="toolbar" />
        <slot name="tools" />
        <NButton :disabled="!canExport" @click="exportPage">
          <template #icon><AppIcon icon="download" /></template>
          {{ t('common.exportCurrentPage') }}
        </NButton>
        <NPopover v-model:show="columnsOpen" placement="bottom-end" trigger="click">
          <template #trigger>
            <NButton :aria-label="t('common.columns')" :title="t('common.columns')" quaternary>
              <template #icon><AppIcon icon="settings" :size="18" /></template>
            </NButton>
          </template>
          <div class="app-table__columns">
            <NCheckbox
              v-for="column in columnOptions"
              :key="column.key"
              :checked="!hiddenKeys.has(column.key)"
              :disabled="visibleCount === 1 && !hiddenKeys.has(column.key)"
              @update:checked="(checked) => setColumnVisible(column.key, checked)"
            >
              {{ column.title }}
            </NCheckbox>
            <NButton size="small" @click="resetColumns">{{ t('common.resetColumns') }}</NButton>
          </div>
        </NPopover>
        <NButton
          :aria-label="zoomLabel"
          :aria-pressed="maximized"
          :title="zoomLabel"
          quaternary
          @click="maximized = !maximized"
        >
          <template #icon><AppIcon :icon="maximized ? 'close' : 'monitor'" :size="18" /></template>
        </NButton>
      </div>
    </div>

    <NDataTable
      :key="tableVersion"
      remote
      flex-height
      size="small"
      :columns="visibleColumns"
      :data="data"
      :loading="loading"
      :pagination="pagination ?? false"
      :row-key="rowKey ?? defaultRowKey"
      :scroll-x="tableWidth"
      @unstable-column-resize="resizeColumn"
      @update:sorter="(value) => emit('update:sorter', value)"
    />
  </div>
</template>

<style lang="scss" scoped>
.app-table {
  display: flex;
  height: 100%;
  min-width: 0;
  min-height: 0;
  flex-direction: column;
  // 表格与卡片边框留出内缩距离，避免内容贴着两侧
  padding: 12px 16px 14px;
  border: 1px solid var(--app-border);
  border-radius: 8px;
  background-color: var(--app-card-bg);
}

.app-table--maximized {
  position: fixed;
  z-index: 100;
  inset: 0;
  border-radius: 0;
}

.app-table__header {
  display: flex;
  flex-shrink: 0;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 2px 2px 12px;
  border-bottom: 1px solid var(--app-border);
}

.app-table__title {
  color: var(--app-text);
  font-size: 13px;
  font-weight: 600;
}

.app-table__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.app-table__columns {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 65vh;
  overflow: auto;
}

// flex-height 的表格需要撑满剩余空间
.app-table :deep(.n-data-table) {
  min-height: 0;
  flex: 1;
}

// 单元格留白略放大，行更透气
.app-table :deep(.n-data-table-th),
.app-table :deep(.n-data-table-td) {
  padding: 10px 12px;
}

// 分页区与表格内容保持一致的左右留白，并居中展示
.app-table :deep(.n-data-table__pagination) {
  justify-content: center;
  padding: 12px 0 2px;
}

.app-table :deep(.n-pagination) {
  flex-wrap: wrap;
  justify-content: center;
  row-gap: 6px;
}
</style>
