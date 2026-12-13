<script lang="ts" setup>
import type { Group } from '@/types/models';
import type { FlatGroup } from '@/utils/group';

import { computed } from 'vue';
import { useRouter } from 'vue-router';

import { NButton, useMessage } from 'naive-ui';

import { deleteGroupApi, getGroupTreeApi, refreshGroupChainApi } from '@/api';
import AppPage from '@/components/AppPage.vue';
import AppTable from '@/components/AppTable.vue';
import { useTable } from '@/composables/use-table';
import { t } from '@/locales';
import { getFlatGroupTree } from '@/utils/group';

import { getGroupColumns, goAddGroup, goEditGroup } from './group-data';

/**
 * 群组列表。
 *
 * `GET /group/getGroups` 按根群组分页并附带所有子群组，不适用于逐行计数的表格。
 * 这里改用 `getGroupTree`（可拿到完整层级）→ 前端拍平 → 本地分页，
 * 行数、序号、"有子群组"判断都以真实数据为准。
 */
const router = useRouter();
const message = useMessage();

const { data, loading, pagination, page, pageSize, reload, query, handleSorter } =
  useTable<FlatGroup>({
    pageSize: 20,
    fetcher: async (params) => {
      const groups = getFlatGroupTree((await getGroupTreeApi()) ?? []);
      const start = (params.page - 1) * params.pageSize;
      return {
        items: groups.slice(start, start + params.pageSize),
        total: groups.length,
      };
    },
  });

const columns = computed(() =>
  getGroupColumns(
    { page, pageSize },
    {
      t,
      onAddChild: (row) => goAddGroup(router, row.id ?? 0),
      onDelete: (row) => void handleDelete(row),
      onEdit: (row) => goEditGroup(router, row),
    },
  ),
);

async function handleDelete(row: Group): Promise<void> {
  await deleteGroupApi({ id: Number(row.id) });
  message.success(t('common.success'));
  await reload();
}

async function handleRefreshChain(): Promise<void> {
  await refreshGroupChainApi();
  message.success(t('common.success'));
  await reload();
}
</script>

<template>
  <AppPage auto-content-height :title="t('groups.list.title')">
    <AppTable
      :columns="columns"
      :data="data"
      :loading="loading"
      :pagination="pagination"
      :title="t('common.dataList')"
      @update:sorter="handleSorter"
    >
      <template #toolbar>
        <NButton type="primary" @click="() => goAddGroup(router)">{{ t('groups.list.addGroup') }}</NButton>
        <NButton @click="handleRefreshChain">{{ t('groups.list.refreshChain') }}</NButton>
      </template>
      <template #tools>
        <NButton @click="query()">{{ t('common.refreshPage') }}</NButton>
        <NButton @click="reload()">{{ t('common.refreshFirstPage') }}</NButton>
      </template>
    </AppTable>
  </AppPage>
</template>

<style lang="scss" scoped>
:deep(.group-name) {
  color: var(--app-text);
}

:deep(.group-name--depth-1) {
  padding-left: 14px;
}

:deep(.group-name--depth-2) {
  padding-left: 28px;
}

:deep(.group-name--depth-3) {
  padding-left: 42px;
}
</style>
