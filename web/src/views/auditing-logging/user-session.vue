<script lang="ts" setup>
import type { DataTableColumns } from 'naive-ui';

import type { AuditSession } from '@/api';

import { computed, h } from 'vue';

import { NButton, NPopconfirm, NSpace, useMessage } from 'naive-ui';

import { getUserSessionListApi, revokeTokenApi } from '@/api';
import AppPage from '@/components/AppPage.vue';
import AppTable from '@/components/AppTable.vue';
import { useTable } from '@/composables/use-table';
import { t } from '@/locales';
import { useUserStore } from '@/stores/user';

/** 审计范围由服务端限定，只有平台管理员可以撤销会话。 */
const message = useMessage();
const userStore = useUserStore();

const { data, loading, pagination, reload, query, handleSorter } =
  useTable<AuditSession>({
    fetcher: (params) => getUserSessionListApi(params),
  });

async function revoke(row: AuditSession) {
  if (!userStore.isPlatformAdmin || !row.sessionId) return;
  await revokeTokenApi({ sessionId: row.sessionId });
  message.success(t('sessions.message.revokeSuccess'));
  await reload();
}

// 列名与单元格文案含译文，必须用 computed 才能跟随语言切换
const auditColumns = computed<DataTableColumns<AuditSession>>(() => [
  { key: 'userId', minWidth: 160, title: t('sessions.columns.userId') },
  { key: 'loginType', title: t('sessions.columns.loginType'), width: 110 },
  { key: 'loginMethod', title: t('sessions.columns.loginMethod'), width: 110 },
  {
    key: 'loginApplication',
    title: t('sessions.columns.loginApplication'),
    width: 100,
  },
  { key: 'loginIp', minWidth: 150, title: t('sessions.columns.loginIp') },
  { key: 'loginVia', minWidth: 120, title: t('sessions.columns.loginVia') },
]);

const columns = computed<DataTableColumns<AuditSession>>(() => userStore.isPlatformAdmin ? [
  { ellipsis: { tooltip: true }, key: 'sessionId', minWidth: 220, title: 'Id' },
  ...auditColumns.value,
  {
    fixed: 'right',
    key: 'action',
    render: (row) =>
      h(NSpace, { justify: 'center' }, () =>
        h(
          NPopconfirm,
          { onPositiveClick: () => void revoke(row) },
          {
            default: () => t('sessions.confirm.revoke'),
            trigger: () =>
              h(
                NButton,
                { text: true, type: 'error' },
                () => t('sessions.actions.revoke'),
              ),
          },
        ),
      ),
    title: t('common.actions'),
    align: 'center',
    titleAlign: 'center',
    width: 100,
  },
] : auditColumns.value);
</script>

<template>
  <AppPage auto-content-height :title="t('sessions.list.title')">
    <AppTable
      :columns="columns"
      :data="data"
      :loading="loading"
      :pagination="pagination"
      :title="t('common.dataList')"
      @update:sorter="handleSorter"
    >
      <template #tools>
        <NButton @click="query()">{{ t('common.refreshPage') }}</NButton>
        <NButton @click="reload()">{{ t('common.refreshFirstPage') }}</NButton>
      </template>
    </AppTable>
  </AppPage>
</template>
