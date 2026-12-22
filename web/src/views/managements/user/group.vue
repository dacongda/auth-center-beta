<script lang="ts" setup>
import type { GroupRow } from './group-data';

import { computed, reactive, ref, watch } from 'vue';
import { useRouter } from 'vue-router';

import { NButton, useMessage } from 'naive-ui';

import { deleteGroupApi, refreshGroupChainApi } from '@/api';
import { deleteVirtualGroupApi } from '@/api/virtual-group';
import AppPage from '@/components/AppPage.vue';
import AppTable from '@/components/AppTable.vue';
import { useTable } from '@/composables/use-table';
import { t } from '@/locales';
import { useUserStore } from '@/stores/user';
import { getFlatGroupTree } from '@/utils/group';

import { getGroupColumns, goAddGroup, goEditGroup } from './group-data';
import { loadGroupCatalog } from './group-tree';
import VirtualGroupEditor from './virtual-group-editor.vue';

const router = useRouter();
const message = useMessage();
const userStore = useUserStore();
const editor = ref<InstanceType<typeof VirtualGroupEditor>>();
const roots = ref<{ label: string; value: number }[]>([]);
const expandedIds = reactive(new Set<number>());
const isExpanded = (row: GroupRow) => row.id != null && expandedIds.has(row.id);

function getVisibleGroups({ tree, byRoot }: Awaited<ReturnType<typeof loadGroupCatalog>>) {
  // 只合并展示行，用户归属和普通群组选择器仍使用原始树。
  const groups: GroupRow[] = [];
  for (const root of tree) {
    if (!root.id) continue;
    const children = byRoot.get(root.id) ?? [];
    const branch = getFlatGroupTree([root], isExpanded);
    if (children.length) branch[0].hasChildren = true;
    groups.push(...branch);
    if (!isExpanded(branch[0])) continue;
    for (const child of children) {
      groups.push({
        id: child.id, name: child.name, isVirtual: true, hasChildren: false,
        parentId: root.id, topId: root.id, parentChain: child.virtualParentChain,
      });
    }
  }
  return groups;
}

// 展开、折叠和分页复用同一次加载（包括在途请求）。
let snapshot: ReturnType<typeof loadGroupCatalog> | undefined;
const { data, loading, pagination, page, pageSize, reload, query, handleSorter } =
  useTable<GroupRow>({
    immediate: false,
    fetcher: async (params) => {
      const request = snapshot ??= loadGroupCatalog(userStore.managementGroupId);
      const catalog = await request;
      if (request === snapshot) {
        roots.value = catalog.tree.flatMap((root) => root.id ? [{ label: root.name, value: root.id }] : []);
      }
      const groups = getVisibleGroups(catalog);
      const start = (params.page - 1) * params.pageSize;
      return { items: groups.slice(start, start + params.pageSize), total: groups.length };
    },
  });

async function refresh(firstPage = false) {
  snapshot = undefined;
  roots.value = [];
  await (firstPage ? reload() : query());
}

watch([() => userStore.userInfo?.userId, () => userStore.managementGroupId], () => {
  expandedIds.clear();
  return refresh(true);
}, { immediate: true });

function toggleGroup(row: GroupRow) {
  if (row.id == null) return;
  if (isExpanded(row)) expandedIds.delete(row.id);
  else expandedIds.add(row.id);
  void query();
}

const columns = computed(() =>
  getGroupColumns(
    { page, pageSize },
    {
      t,
      isExpanded,
      onToggle: toggleGroup,
      canEditPhysical: (row) => userStore.isPlatformAdmin
        || (userStore.isAdmin && Number(row.parentId) !== 0),
      canAddChild: () => userStore.isAdmin,
      onAddChild: (row) => goAddGroup(router, row.id ?? 0),
      onDelete: (row) => void handleDelete(row),
      onEdit: (row) => row.isVirtual ? editor.value?.open(row.id) : goEditGroup(router, row),
    },
  ),
);

async function handleDelete(row: GroupRow): Promise<void> {
  if (row.isVirtual) await deleteVirtualGroupApi(Number(row.id));
  else await deleteGroupApi({ id: Number(row.id) });
  message.success(t('common.success'));
  await refresh(true);
}

async function handleRefreshChain(): Promise<void> {
  await refreshGroupChainApi();
  message.success(t('common.success'));
  await refresh(true);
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
        <NButton v-if="userStore.isPlatformAdmin" type="primary" @click="goAddGroup(router)">{{ t('groups.list.addGroup') }}</NButton>
        <NButton :disabled="!roots.length" @click="editor?.open()">{{ t('virtualGroups.add') }}</NButton>
        <NButton v-if="userStore.isPlatformAdmin" @click="handleRefreshChain">{{ t('groups.list.refreshChain') }}</NButton>
      </template>
      <template #tools>
        <NButton @click="refresh()">{{ t('common.refreshPage') }}</NButton>
        <NButton @click="refresh(true)">{{ t('common.refreshFirstPage') }}</NButton>
      </template>
    </AppTable>
    <VirtualGroupEditor ref="editor" :roots="roots" @saved="refresh()" />
  </AppPage>
</template>

<style lang="scss" scoped>
:deep(.group-name) {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  color: var(--app-text);
}

:deep(.group-name__toggle) {
  width: 24px;
  flex: 0 0 24px;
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
