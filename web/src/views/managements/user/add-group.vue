<script lang="ts" setup>
import type { SelectOption, TreeOption } from 'naive-ui';

import type { Group } from '@/types/models';

import { computed, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { useMediaQuery } from '@vueuse/core';

import {
  NButton,
  NCard,
  NForm,
  NFormItem,
  NInput,
  NSelect,
  NSpin,
  NSwitch,
  NTreeSelect,
  useMessage,
} from 'naive-ui';
import { z } from 'zod';

import {
  addGroupApi,
  getApplicationsByGroupIdApi,
  getGroupApi,
  getGroupTreeApi,
  updateGroupApi,
} from '@/api';
import AppPage from '@/components/AppPage.vue';
import { useZodForm } from '@/composables/use-zod-form';
import { t } from '@/locales';
import { businessRoles, isBusinessRole } from '@/utils/group';

import { toGroupTreeOptions } from './group-tree';

/**
 * 群组新增 / 编辑共用。
 * 字段与旧版一致：群组名、显示名、默认应用、禁止注册、默认角色组、上级群组。
 * 上级群组由群组列表「增加下属」或用户页右键「添加子群组」通过 ?parentId= 传入。
 */
defineOptions({ name: 'EditGroup' });

const route = useRoute();
const router = useRouter();
const message = useMessage();
const narrowForm = useMediaQuery('(max-width: 640px)');

const groupId = computed(() => (route.params.id ? Number(route.params.id) : null));
const editing = computed(() => Boolean(groupId.value));

/** 新增时从 query 读取上级群组（替代旧版 router.push({ state })） */
function queryParentId(): number {
  const raw = route.query.parentId;
  const value = Array.isArray(raw) ? raw[0] : raw;
  const parentId = Number(value);
  return Number.isFinite(parentId) && parentId > 0 ? parentId : 0;
}

/** schema 用工厂函数：每次校验时构建，提示文案跟随当前语言 */
const schema = () =>
  z.object({
    allowBulkSshKeys: z.boolean(),
    defaultApplicationId: z.number().nullable(),
    defaultRoles: z.array(z.string()).refine((roles) => roles.every(isBusinessRole), t('users.validation.businessRole')),
    disableSignup: z.boolean(),
    // 后端 Group.DisplayName 是 [Required] 且不允许空串，留空会被模型校验直接拒绝
    displayName: z.string().trim().min(1, t('groups.validation.displayNameRequired')),
    name: z.string().trim().min(1, t('groups.validation.nameRequired')),
    parentId: z
      .number()
      .nullable()
      .refine(
        (value) => value === null || value !== groupId.value,
        t('groups.validation.parentSelf'),
      ),
  });

type GroupFormValues = z.infer<ReturnType<typeof schema>>;

function createEmptyValues(): GroupFormValues {
  return {
    allowBulkSshKeys: false,
    defaultApplicationId: null,
    defaultRoles: [],
    disableSignup: false,
    displayName: '',
    name: '',
    parentId: queryParentId(),
  };
}

function toFormValues(group: Group): GroupFormValues {
  return {
    allowBulkSshKeys: group.allowBulkSshKeys ?? false,
    defaultApplicationId: group.defaultApplicationId ?? null,
    defaultRoles: businessRoles(group.defaultRoles),
    disableSignup: Boolean(group.disableSignup),
    displayName: group.displayName ?? '',
    name: group.name,
    parentId: group.parentId ?? 0,
  };
}

const form = useZodForm(schema, createEmptyValues());

const groupTree = ref<TreeOption[]>([]);
const applicationOptions = ref<SelectOption[]>([]);
const loading = ref(false);
const saving = ref(false);

async function loadGroupTree(): Promise<void> {
  try {
    const groups = await getGroupTreeApi();
    groupTree.value = toGroupTreeOptions(groups ?? [], true);
  } catch {
    // 请求失败时保留虚拟 root；错误提示由请求层弹出。
    groupTree.value = [{ id: 0, name: 'root' }];
  }
}

/** 默认应用候选：编辑时按群组查（与旧版一致）；新增时列表为空 */
async function loadApplications(): Promise<void> {
  if (!groupId.value) {
    applicationOptions.value = [];
    return;
  }
  const applications = await getApplicationsByGroupIdApi(groupId.value);
  applicationOptions.value = (applications ?? []).map((item) => ({
    label: String(item.name ?? ''),
    value: Number(item.id ?? 0),
  }));
}

async function loadForm(): Promise<void> {
  loading.value = true;
  form.clearError();
  try {
    if (groupId.value) {
      const group = await getGroupApi({ id: groupId.value });
      form.reset(toFormValues(group));
    } else {
      form.reset(createEmptyValues());
    }
  } finally {
    loading.value = false;
  }
}

async function handleSubmit(): Promise<void> {
  if (!form.validate()) return;
  const values = form.model;
  saving.value = true;
  try {
    const payload = {
      allowBulkSshKeys: values.allowBulkSshKeys,
      defaultApplicationId: values.defaultApplicationId,
      defaultRoles: businessRoles(values.defaultRoles),
      disableSignup: values.disableSignup,
      displayName: values.displayName.trim(),
      name: values.name.trim(),
      parentId: values.parentId ?? 0,
    };
    if (groupId.value) {
      await updateGroupApi({ ...payload, id: groupId.value });
      message.success(t('common.success'));
      await router.push({ name: 'Groups' });
    } else {
      await addGroupApi(payload);
      message.success(t('common.success'));
      await router.push({ name: 'Groups' });
    }
  } catch {
    // 保存失败的错误提示由请求层统一弹出
  } finally {
    saving.value = false;
  }
}

function handleReset(): void {
  void loadForm();
}

onMounted(() => {
  void loadGroupTree();
  void loadApplications();
  void loadForm();
});

// AddGroup / EditGroup 共用同一路由组件，参数变化时重新加载
watch(groupId, () => {
  void loadApplications();
  void loadForm();
});
</script>

<template>
  <AppPage :title="editing ? t('groups.form.editTitle') : t('groups.form.addTitle')">
    <template #extra>
      <NButton @click="router.back()">{{ t('groups.form.back') }}</NButton>
    </template>

    <NCard>
      <NSpin :show="loading">
        <NForm :label-placement="narrowForm ? 'top' : 'left'" label-width="auto">
          <NFormItem
            :feedback="form.feedback('name')"
            :validation-status="form.status('name')"
            :label="t('groups.form.name')"
          >
            <NInput
              v-model:value="form.model.name"
              :placeholder="t('groups.form.namePlaceholder')"
              @update:value="() => form.clearError('name')"
            />
          </NFormItem>

          <NFormItem
            :feedback="form.feedback('displayName')"
            :validation-status="form.status('displayName')"
            :label="t('groups.form.displayName')"
          >
            <NInput
              v-model:value="form.model.displayName"
              :placeholder="t('groups.form.displayNamePlaceholder')"
              @update:value="() => form.clearError('displayName')"
            />
          </NFormItem>

          <NFormItem v-if="!form.model.parentId" :label="t('groups.form.defaultApplication')">
            <NSelect
              v-model:value="form.model.defaultApplicationId"
              :options="applicationOptions"
              clearable
              filterable
              :placeholder="t('ui.placeholderSelect')"
            />
          </NFormItem>

          <NFormItem v-if="!form.model.parentId" :label="t('groups.form.disableSignup')">
            <NSwitch v-model:value="form.model.disableSignup" />
          </NFormItem>

          <NFormItem :label="t('groups.form.allowBulkSshKeys')" :feedback="t('groups.form.bulkSshKeysHint')">
            <NSwitch v-model:value="form.model.allowBulkSshKeys" :aria-label="t('groups.form.allowBulkSshKeys')" />
          </NFormItem>

          <NFormItem
            :label="t('groups.form.defaultRoles')"
            :feedback="form.feedback('defaultRoles') ?? t('users.form.rolesHint')"
            :validation-status="form.status('defaultRoles')"
          >
            <NSelect
              v-model:value="form.model.defaultRoles"
              filterable
              multiple
              :placeholder="t('users.form.rolesPlaceholder')"
              tag
              @update:value="() => form.clearError('defaultRoles')"
            />
          </NFormItem>

          <NFormItem
            :feedback="form.feedback('parentId')"
            :validation-status="form.status('parentId')"
            :label="t('groups.form.parentId')"
          >
            <NTreeSelect
              v-model:value="form.model.parentId"
              :default-expanded-keys="[0]"
              :options="groupTree"
              children-field="children"
              clearable
              filterable
              key-field="id"
              label-field="name"
              :placeholder="t('ui.placeholderSelect')"
              @update:value="() => form.clearError('parentId')"
            />
          </NFormItem>

          <div class="form-actions">
            <NButton @click="handleReset">{{ t('common.reset') }}</NButton>
            <NButton :loading="saving" type="primary" @click="handleSubmit">{{ t('common.submit') }}</NButton>
          </div>
        </NForm>
      </NSpin>
    </NCard>
  </AppPage>
</template>
