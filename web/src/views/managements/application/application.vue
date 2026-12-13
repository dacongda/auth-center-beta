<script lang="ts" setup>
import type { ApplicationDetail } from '@/types/models';

import { computed } from 'vue';
import { useRouter } from 'vue-router';

import { NButton, useMessage } from 'naive-ui';

import { getApplicationListApi, removeApplicationApi } from '@/api';
import AppPage from '@/components/AppPage.vue';
import AppTable from '@/components/AppTable.vue';
import { useTable } from '@/composables/use-table';
import { t } from '@/locales';

import { getApplicationColumns } from './application-data';

/** 应用列表 */
const router = useRouter();
const message = useMessage();

const { data, loading, pagination, reload, query, handleSorter } =
  useTable<ApplicationDetail>({
    fetcher: (params) => getApplicationListApi(params),
  });

function goAdd() {
  void router.push({ name: 'AddApplication' });
}

function goEdit(row: ApplicationDetail) {
  void router.push({ name: 'EditApplication', params: { id: row.id } });
}

async function handleDelete(row: ApplicationDetail) {
  await removeApplicationApi({ id: Number(row.id) });
  message.success(t('applications.message.deleteSuccess'));
  await reload();
}

// 列名与单元格文案含译文，必须用 computed 才能跟随语言切换
const columns = computed(() =>
  getApplicationColumns({
    onDelete: (row) => void handleDelete(row),
    onEdit: goEdit,
    t,
  }),
);
</script>

<template>
  <AppPage auto-content-height :title="t('applications.list.title')">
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
          {{ t('applications.list.add') }}
        </NButton>
      </template>
      <template #tools>
        <NButton @click="query()">{{ t('common.refreshPage') }}</NButton>
        <NButton @click="reload()">{{ t('common.refreshFirstPage') }}</NButton>
      </template>
    </AppTable>
  </AppPage>
</template>
