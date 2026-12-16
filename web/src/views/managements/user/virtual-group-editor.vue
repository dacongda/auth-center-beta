<script lang="ts" setup>
import type { VirtualGroupMember } from '@/api/virtual-group';

import { ref, watch } from 'vue';

import { NButton, NForm, NFormItem, NInput, NModal, NSelect, NSpace, NSwitch, useMessage } from 'naive-ui';

import { getVirtualGroupApi, getVirtualGroupCandidatesApi, saveVirtualGroupApi } from '@/api/virtual-group';
import { t } from '@/locales';
import { useUserStore } from '@/stores/user';

const userStore = useUserStore();
const message = useMessage();
const props = defineProps<{ roots: { label: string; value: number }[] }>();
const emit = defineEmits<{ saved: [] }>();

const visible = ref(false);
const busy = ref(false);
const id = ref(0);
const name = ref('');
const rootId = ref<number | null>(null);
const memberIds = ref<string[]>([]);
const allowBulkSshKeys = ref(false);
const search = ref('');
const searching = ref(false);
const options = ref<{ label: string; value: string }[]>([]);
const savedLabels = ref(new Map<string, string>());

function memberLabel(member: VirtualGroupMember) {
  return `${member.name} (${member.id}) · ${member.groupName}`;
}

// 已保存成员不一定在当前搜索结果中。
function savedOption(value: string) {
  return { value, label: savedLabels.value.get(value) ?? value };
}

async function open(groupId?: number) {
  busy.value = true;
  try {
    const detail = groupId ? await getVirtualGroupApi(groupId) : null;
    id.value = detail?.id ?? 0;
    name.value = detail?.name ?? '';
    allowBulkSshKeys.value = detail?.allowBulkSshKeys ?? false;
    rootId.value = detail?.rootGroupId ?? (props.roots.length === 1 ? props.roots[0].value : null);
    const members = detail?.members ?? [];
    savedLabels.value = new Map(members.map((member) => [member.id, memberLabel(member)]));
    memberIds.value = members.map((member) => member.id);
    search.value = '';
    visible.value = true;
  } catch {
    // 请求层已提示，详情加载失败时不打开空表单。
  } finally {
    busy.value = false;
  }
}

// 搜索、切换组织或关闭弹窗后，旧结果不再写入当前候选集。
watch([visible, rootId, search], ([show, root, keyword], _, onCleanup) => {
  options.value = [];
  if (!show || !root) return;
  searching.value = true;
  let active = true;
  const timer = setTimeout(async () => {
    const members = await getVirtualGroupCandidatesApi(root, keyword.trim()).catch(() => []);
    if (!active) return;
    options.value = members.map((member) => ({ value: member.id, label: memberLabel(member) }));
    searching.value = false;
  }, keyword ? 200 : 0);
  onCleanup(() => {
    active = false;
    clearTimeout(timer);
  });
});

async function save() {
  const rootGroupId = rootId.value;
  if (!rootGroupId || !props.roots.some(({ value }) => value === rootGroupId)) {
    message.warning(t('virtualGroups.organizationRequired'));
    return;
  }
  if (!name.value.trim()) {
    message.warning(t('virtualGroups.nameRequired'));
    return;
  }
  busy.value = true;
  try {
    await saveVirtualGroupApi({
      id: id.value, name: name.value.trim(), rootGroupId, memberIds: memberIds.value, allowBulkSshKeys: allowBulkSshKeys.value,
    });
    visible.value = false;
    message.success(t('common.success'));
    emit('saved');
  } catch {
    // 保留未保存的编辑内容。
  } finally {
    busy.value = false;
  }
}

defineExpose({ open });
</script>

<template>
    <NModal
      v-model:show="visible" preset="card" style="width: min(560px, 94vw)"
      :title="id ? t('virtualGroups.edit') : t('virtualGroups.add')"
      :closable="!busy" :mask-closable="false" :close-on-esc="!busy"
    >
      <NForm label-placement="top" :disabled="busy" @submit.prevent="save">
        <NFormItem :label="t('virtualGroups.organization')" required>
          <NSelect
            v-model:value="rootId" :disabled="!!id || !userStore.isPlatformAdmin" :options="roots"
            :placeholder="t('virtualGroups.organizationRequired')" filterable
            @update:value="memberIds = []; search = ''; allowBulkSshKeys = false"
          />
        </NFormItem>
        <NFormItem :label="t('virtualGroups.name')" required>
          <NInput v-model:value="name" :maxlength="100" :placeholder="t('virtualGroups.nameRequired')" />
        </NFormItem>
        <NFormItem :label="t('virtualGroups.members')" :feedback="t('virtualGroups.description')">
          <NSelect
            :key="rootId ?? 0" v-model:value="memberIds" multiple remote filterable clearable
            :disabled="!rootId" :options="options" :loading="searching" :placeholder="t('virtualGroups.search')"
            :fallback-option="savedOption"
            @search="search = $event" @update:value="search = ''" @update:show="search = ''"
          />
        </NFormItem>
        <NFormItem :label="t('groups.form.allowBulkSshKeys')" :feedback="t('virtualGroups.bulkSshKeysHint')">
          <NSwitch v-model:value="allowBulkSshKeys" :aria-label="t('groups.form.allowBulkSshKeys')" />
        </NFormItem>
        <NSpace justify="end">
          <NButton :disabled="busy" @click="visible = false">{{ t('common.cancel') }}</NButton>
          <NButton attr-type="submit" :loading="busy" type="primary">{{ t('common.save') }}</NButton>
        </NSpace>
      </NForm>
    </NModal>
</template>
