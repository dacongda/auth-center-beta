<script lang="ts" setup>
import type { Provider } from '@/types/models';

import { computed } from 'vue';
import { useRouter } from 'vue-router';

import { NButton, useMessage } from 'naive-ui';

import { getProviderListApi, removeProviderApi } from '@/api';
import AppPage from '@/components/AppPage.vue';
import AppTable from '@/components/AppTable.vue';
import { useTable } from '@/composables/use-table';
import { t } from '@/locales';

import { getProviderColumns } from './provider-data';

/** 身份提供者列表 */
const router = useRouter();
const message = useMessage();

const { data, loading, pagination, reload, query, handleSorter } =
  useTable<Provider>({
    fetcher: (params) => getProviderListApi(params),
  });

function goAdd() {
  void router.push({ name: 'AddProvider' });
}

function goEdit(row: Provider) {
  void router.push({ name: 'EditProvider', params: { id: row.id } });
}

async function handleDelete(row: Provider) {
  await removeProviderApi({ id: Number(row.id) });
  message.success(t('common.success'));
  await reload();
}

const columns = computed(() =>
  getProviderColumns({
    t,
    onDelete: (row) => void handleDelete(row),
    onEdit: goEdit,
  }),
);
</script>

<template>
  <AppPage auto-content-height :title="t('providers.list.title')">
    <AppTable
      :columns="columns"
      :data="data"
      :loading="loading"
      :pagination="pagination"
      :title="t('common.dataList')"
      @update:sorter="handleSorter"
    >
      <template #toolbar>
        <NButton type="primary" @click="goAdd">
          {{ t('providers.list.addButton') }}
        </NButton>
      </template>
      <template #tools>
        <NButton @click="query()">{{ t('common.refreshPage') }}</NButton>
        <NButton @click="reload()">{{ t('common.refreshFirstPage') }}</NButton>
      </template>
    </AppTable>
  </AppPage>
</template>
