<script lang="ts" setup>
import type { DataTableColumns } from 'naive-ui';
import type { OperationLog } from '@/api';

import { computed, h, ref } from 'vue';
import { NButton, NInput, NTag } from 'naive-ui';

import { getOperationLogListApi } from '@/api';
import AppPage from '@/components/AppPage.vue';
import AppTable from '@/components/AppTable.vue';
import { useTable } from '@/composables/use-table';
import { t, te } from '@/locales';
import { displayText, formatDateTime } from '@/utils/format';

const search = ref('');
const userId = ref('');
const { data, loading, pagination, query, reload } = useTable<OperationLog>({
  fetcher: (params) => getOperationLogListApi({ ...params, userId: userId.value || undefined }),
});

function applyFilter() {
  userId.value = search.value.trim();
  void reload();
}

const columns = computed<DataTableColumns<OperationLog>>(() => [
  { key: 'occurredAt', title: t('operations.occurredAt'), width: 175, render: row => formatDateTime(row.occurredAt) },
  {
    key: 'userId', title: t('operations.account'), minWidth: 140, ellipsis: { tooltip: true },
    render: row => row.userId ?? t('operations.anonymous'),
  },
  {
    key: 'operation', title: t('operations.operation'), minWidth: 170,
    render: row => {
      const key = `operations.names.${row.operation}`;
      return te(key) ? t(key) : row.operation;
    },
  },
  {
    key: 'targetId', title: t('operations.targetId'), minWidth: 125, ellipsis: { tooltip: true },
    render: row => displayText(row.targetId),
  },
  {
    key: 'outcome', title: t('operations.outcome'), minWidth: 135,
    render: ({ outcome }) => h(NTag, {
      size: 'small', type: outcome === 'success' ? 'success' : outcome === 'failure' ? 'error' : 'warning',
    }, () => t(`operations.results.${outcome}`)),
  },
  { key: 'ipAddress', title: t('operations.ipAddress'), minWidth: 145, ellipsis: { tooltip: true } },
  { key: 'method', title: t('operations.method'), width: 105 },
  { key: 'statusCode', title: t('operations.statusCode'), width: 115 },
  { key: 'traceId', title: t('operations.traceId'), minWidth: 200, ellipsis: { tooltip: true } },
]);
</script>

<template>
  <AppPage auto-content-height :title="t('menu.operations')">
    <AppTable
      :columns="columns"
      :data="data"
      :loading="loading"
      :pagination="pagination"
      :title="t('common.dataList')"
    >
      <template #tools>
        <NInput
          v-model:value="search"
          clearable
          style="width: 200px"
          :placeholder="t('operations.searchPlaceholder')"
          @keyup.enter="applyFilter"
          @clear="search = ''; applyFilter()"
        />
        <NButton type="primary" @click="applyFilter">{{ t('common.search') }}</NButton>
        <NButton @click="query()">{{ t('common.refreshPage') }}</NButton>
      </template>
    </AppTable>
  </AppPage>
</template>
