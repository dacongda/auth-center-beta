<script lang="ts" setup>
import type { DropdownOption, TreeOption, UploadFileInfo } from 'naive-ui';

import type { Group } from '@/types/models';

import type { UserRow } from './user-data';

import { computed, onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';

import {
  NButton,
  NDropdown,
  NModal,
  NSelect,
  NSplit,
  NTable,
  NTree,
  NUpload,
  NUploadDragger,
  useMessage,
} from 'naive-ui';

import type { ImportUserFailure, ImportUserResult, ImportUserRow } from '@/api';

import { getGroupTreeApi, getUserListApi, importUserApi, removeUserApi } from '@/api';
import AppPage from '@/components/AppPage.vue';
import AppTable from '@/components/AppTable.vue';
import { useTable } from '@/composables/use-table';
import { t } from '@/locales';
import { useUserStore } from '@/stores/user';

import { goAddGroup, goEditGroup } from './group-data';
import { flattenGroups, toGroupTreeOptions } from './group-tree';
import { goAddUser, goEditUser, getUserColumns } from './user-data';

/**
 * 用户列表：左侧群组树（右键菜单：添加子群组 / 查看群组信息），
 * 右侧用户表格（点击树节点按 parentChain 过滤）。
 */
const router = useRouter();
const message = useMessage();
const userStore = useUserStore();

const rawGroups = ref<Group[]>([]);
const groupTree = computed(() => toGroupTreeOptions(rawGroups.value, userStore.isPlatformAdmin));

/** 当前选中节点的 parentChain / 群组 id（root = 不过滤） */
const currentParentChain = ref<null | string>(null);
const currentGroupId = ref<null | number>(null);

const { data, loading, pagination, reload, query, handleSorter } = useTable<
  UserRow,
  { parentChain: null | string } & Record<string, unknown>
>({
  extra: () => ({ parentChain: currentParentChain.value }),
  fetcher: (params) => getUserListApi(params),
});

const columns = computed(() =>
  getUserColumns({
    t,
    onDelete: (row) => void handleDelete(row),
    onEdit: (row) => goEditUser(router, row),
  }),
);

async function handleDelete(row: UserRow): Promise<void> {
  await removeUserApi({ id: row.id });
  message.success(t('common.success'));
  await reload();
}

/** 只有平台管理员可以在虚拟 root 下查看全部群组和未分组用户。 */
async function loadGroupTree(): Promise<void> {
  try {
    rawGroups.value = await getGroupTreeApi(userStore.managementGroupId);
  } catch {
    rawGroups.value = [];
  }
}

function handleNodeClick(option: TreeOption): void {
  dropdownVisible.value = false;
  const parentChain = typeof option.parentChain === 'string' ? option.parentChain : '';
  const id = typeof option.id === 'number' ? option.id : 0;
  currentParentChain.value = parentChain || null;
  currentGroupId.value = id > 0 ? id : null;
  void reload();
}

/* -------------------------------------------------------------------------
 * 右键菜单
 * ----------------------------------------------------------------------- */
const dropdownVisible = ref(false);
const dropdownX = ref(0);
const dropdownY = ref(0);
const contextGroup = ref<null | { id: number; name: string }>(null);
const dropdownOptions = computed<DropdownOption[]>(() => [
  { key: 'add', label: t('users.tree.addChildGroup') },
  { disabled: contextGroup.value?.id === 0, key: 'view', label: t('users.tree.viewGroupInfo') },
]);

function handleNodeContextMenu(event: MouseEvent, option: TreeOption): void {
  if (!userStore.isPlatformAdmin) return;
  event.preventDefault();
  const id = typeof option.id === 'number' ? option.id : 0;
  contextGroup.value = { id, name: String(option.name ?? '') };
  dropdownX.value = event.clientX;
  dropdownY.value = event.clientY;
  dropdownVisible.value = true;
}

function nodeProps({ option }: { option: TreeOption }) {
  return {
    onClick: () => handleNodeClick(option),
    onContextmenu: (event: MouseEvent) => handleNodeContextMenu(event, option),
  };
}

function handleDropdownSelect(key: string | number): void {
  dropdownVisible.value = false;
  const group = contextGroup.value;
  if (!group) return;
  if (key === 'add') {
    goAddGroup(router, group.id);
  } else if (key === 'view') {
    goEditGroup(router, { id: group.id });
  }
}

/* -------------------------------------------------------------------------
 * Excel 导入用户（旧版在群组列表行内提供，此处按新页面结构放到用户列表工具栏）
 * 后端约定：成功 → { successImportList, failImportList: [], createdCount, updatedCount }
 *           校验失败 → code=-1，逐行明细在 data.failImportList（经 ApiError.payload 取）
 * ----------------------------------------------------------------------- */
const importVisible = ref(false);
const importGroupId = ref<null | number>(null);
const importFileList = ref<UploadFileInfo[]>([]);
const importLoading = ref(false);
const successImportList = ref<ImportUserRow[]>([]);
const failImportList = ref<ImportUserFailure[]>([]);
/** 导入结果摘要存结构化数据，展示文案用 computed，切换语言后仍能跟随 */
type ImportSummary =
  | { count: number; type: 'failure' }
  | { created: number; type: 'success'; updated: number };
const importSummary = ref<ImportSummary | null>(null);
const importSummaryText = computed(() => {
  const summary = importSummary.value;
  if (!summary) return '';
  return summary.type === 'success'
    ? t('users.import.summarySuccess', {
      created: summary.created,
      updated: summary.updated,
    })
    : t('users.import.summaryFailed', { count: summary.count });
});

const importGroupOptions = computed(() =>
  flattenGroups(rawGroups.value)
    .filter((group) => (group.id ?? 0) > 0)
    .map((group) => ({
      label: group.parentChain || group.name,
      value: group.id ?? 0,
    })),
);

function openImport(): void {
  importVisible.value = true;
  importFileList.value = [];
  successImportList.value = [];
  failImportList.value = [];
  importSummary.value = null;
  importGroupId.value = currentGroupId.value ?? userStore.managementGroupId;
}

async function handleImportUser(): Promise<void> {
  const file = importFileList.value[0]?.file;
  if (!importGroupId.value || !importGroupOptions.value.some(({ value }) => value === importGroupId.value)) {
    message.warning(t('users.import.groupRequired'));
    return;
  }
  if (!file) {
    message.warning(t('users.import.fileRequired'));
    return;
  }

  importLoading.value = true;
  try {
    const result = await importUserApi(importGroupId.value, file);
    const created = result?.createdCount ?? 0;
    const updated = result?.updatedCount ?? 0;
    importSummary.value = { created, type: 'success', updated };
    message.success(importSummaryText.value);
    successImportList.value = result?.successImportList ?? [];
    failImportList.value = result?.failImportList ?? [];
    await reload();
  } catch (error) {
    // 校验失败时明细在错误载荷里，展示出来才有意义
    const payload = (error as { payload?: ImportUserResult }).payload;
    successImportList.value = payload?.successImportList ?? [];
    failImportList.value = payload?.failImportList ?? [];
    importSummary.value = failImportList.value.length
      ? { count: failImportList.value.length, type: 'failure' }
      : null;
  } finally {
    importLoading.value = false;
  }
}

onMounted(() => {
  void loadGroupTree();
});
</script>

<template>
  <AppPage auto-content-height :title="t('users.list.title')">
    <NSplit
      class="user-page"
      :default-size="0.18"
      :max="0.6"
      :min="0.12"
      direction="horizontal"
    >
      <template #1>
        <div class="user-page__aside">
          <NButton v-if="userStore.isPlatformAdmin" block type="primary" @click="() => goAddGroup(router, 0)">
            {{ t('users.list.addGroup') }}
          </NButton>
          <div class="user-page__tree">
            <NTree
              :data="groupTree"
              :default-expanded-keys="[userStore.managementGroupId ?? 0]"
              :default-selected-keys="[userStore.managementGroupId ?? 0]"
              :node-props="nodeProps"
              children-field="children"
              key-field="id"
              label-field="name"
              selectable
              show-line
            />
          </div>
        </div>
      </template>

      <template #2>
        <div class="user-page__main">
          <AppTable
            :columns="columns"
            :data="data"
            :loading="loading"
            :pagination="pagination"
            :title="t('common.dataList')"
            @update:sorter="handleSorter"
          >
            <template #toolbar>
              <NButton type="primary" @click="() => goAddUser(router)">
                {{ t('users.list.addUser') }}
              </NButton>
              <NButton @click="openImport">{{ t('users.import.title') }}</NButton>
              <NButton tag="a" href="/user-import-template.xlsx" download>{{ t('users.import.downloadTemplate') }}</NButton>
            </template>
            <template #tools>
              <NButton @click="query()">{{ t('common.refreshPage') }}</NButton>
              <NButton @click="reload()">{{ t('common.refreshFirstPage') }}</NButton>
            </template>
          </AppTable>
        </div>
      </template>
    </NSplit>

    <NDropdown
      v-if="userStore.isPlatformAdmin"
      :options="dropdownOptions"
      :show="dropdownVisible"
      :x="dropdownX"
      :y="dropdownY"
      placement="bottom-start"
      trigger="manual"
      @clickoutside="dropdownVisible = false"
      @select="handleDropdownSelect"
    />

    <NModal
      v-model:show="importVisible"
      :style="{ width: '720px' }"
      preset="card"
      :title="t('users.import.title')"
    >
      <div class="user-import">
        <a href="/user-import-template.xlsx" download>{{ t('users.import.downloadTemplate') }}</a>
        <NSelect
          v-model:value="importGroupId"
          :options="importGroupOptions"
          filterable
          :placeholder="t('users.import.groupPlaceholder')"
        />

        <NUpload
          v-model:file-list="importFileList"
          :default-upload="false"
          :max="1"
          accept=".xlsx"
        >
          <NUploadDragger>
            <div class="app-hint">{{ t('users.import.uploadHint') }}</div>
          </NUploadDragger>
        </NUpload>

        <NButton :loading="importLoading" block type="primary" @click="handleImportUser">
          {{ t('users.import.title') }}
        </NButton>

        <NTable
          v-if="successImportList.length > 0 || failImportList.length > 0"
          size="small"
        >
          <thead>
            <tr>
              <th>{{ t('users.import.columns.row') }}</th>
              <th>{{ t('users.import.columns.userId') }}</th>
              <th>{{ t('users.import.columns.name') }}</th>
              <th>{{ t('users.import.columns.email') }}</th>
              <th>{{ t('users.import.columns.phone') }}</th>
              <th>{{ t('users.import.columns.statusReason') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(item, index) in successImportList" :key="`success-${index}`">
              <td>-</td>
              <td>{{ item.id }}</td>
              <td>{{ item.name }}</td>
              <td>{{ item.email }}</td>
              <td>{{ item.phone }}</td>
              <td>{{ t('users.import.statusSuccess') }}</td>
            </tr>
            <tr v-for="(item, index) in failImportList" :key="`fail-${index}`">
              <td>{{ item.row ?? '-' }}</td>
              <td>{{ item.id ?? '-' }}</td>
              <td>{{ item.name ?? '-' }}</td>
              <td>-</td>
              <td>-</td>
              <td class="user-import__error">
                {{ item.message || t('users.import.statusFailed') }}
              </td>
            </tr>
          </tbody>
        </NTable>
        <div v-else class="app-hint">
          {{ importSummaryText || t('users.import.emptyHint') }}
        </div>
        <div v-if="importSummary && (successImportList.length > 0 || failImportList.length > 0)" class="app-hint">
          {{ importSummaryText }}
        </div>
      </div>
    </NModal>
  </AppPage>
</template>

<style lang="scss" scoped>
.user-page {
  height: 100%;
}

.user-page__aside {
  display: flex;
  height: 100%;
  flex-direction: column;
  gap: 8px;
  padding-right: 12px;
}

.user-page__tree {
  overflow: auto;
  flex: 1;
  min-height: 0;
  padding: 8px;
  border: 1px solid var(--app-border);
  border-radius: 8px;
  background-color: var(--app-card-bg);
}

.user-page__main {
  height: 100%;
  min-width: 0;
  padding-left: 12px;
}

.user-import {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
</style>
