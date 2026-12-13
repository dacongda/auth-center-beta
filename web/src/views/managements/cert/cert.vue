<script lang="ts" setup>
import type { Cert } from '@/types/models';

import { computed } from 'vue';
import { useRouter } from 'vue-router';

import { NButton, useMessage } from 'naive-ui';

import { deleteCertApi, getCertListApi } from '@/api';
import AppPage from '@/components/AppPage.vue';
import AppTable from '@/components/AppTable.vue';
import { useTable } from '@/composables/use-table';
import { t } from '@/locales';

import { getCertColumns, goAddCert, goEditCert } from './cert-data';

/** 证书列表 */
const router = useRouter();
const message = useMessage();

const { data, loading, pagination, reload, query, handleSorter } = useTable<Cert>({
  fetcher: (params) => getCertListApi(params),
});

const columns = computed(() =>
  getCertColumns({
    t,
    onDelete: (row) => void handleDelete(row),
    onEdit: (row) => goEditCert(router, row),
  }),
);

async function handleDelete(row: Cert): Promise<void> {
  await deleteCertApi({ id: Number(row.id) });
  message.success(t('common.success'));
  await reload();
}
</script>

<template>
  <AppPage auto-content-height :title="t('certs.list.title')">
    <AppTable
      :columns="columns"
      :data="data"
      :loading="loading"
      :pagination="pagination"
      :title="t('common.dataList')"
      @update:sorter="handleSorter"
    >
      <template #toolbar>
        <NButton type="primary" @click="() => goAddCert(router)">
          {{ t('certs.list.addButton') }}
        </NButton>
      </template>
      <template #tools>
        <NButton @click="query()">{{ t('common.refreshPage') }}</NButton>
        <NButton @click="reload()">{{ t('common.refreshFirstPage') }}</NButton>
      </template>
    </AppTable>
  </AppPage>
</template>
