<script lang="ts" setup>
import type { SelectOption, TreeOption } from 'naive-ui';

import type { Group } from '@/types/models';

import { computed, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { useMediaQuery } from '@vueuse/core';

import {
  NButton,
  NCard,
  NCheckbox,
  NCheckboxGroup,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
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
import { useUserStore } from '@/stores/user';
import { PASSWORD_HASH_METHODS } from '@/types/models';
import { businessRoles, isBusinessRole } from '@/utils/group';
import {
  DEFAULT_PASSWORD_MIN_LENGTH,
  PASSWORD_CHARACTER_CLASSES,
  PASSWORD_MIN_LENGTH_LIMIT,
  passwordCharacterRequirement,
  requiredPasswordCharacters,
} from '@/utils/password-policy';

import { toGroupTreeOptions } from './group-tree';

/**
 * 群组新增 / 编辑共用。
 * 密码策略仅由顶级群组设置，下属群组继承。
 * 上级群组由群组列表「增加下属」或用户页右键「添加子群组」通过 ?parentId= 传入。
 */
defineOptions({ name: 'EditGroup' });

const route = useRoute();
const router = useRouter();
const message = useMessage();
const userStore = useUserStore();
const narrowForm = useMediaQuery('(max-width: 640px)');

const groupId = computed(() => (route.params.id ? Number(route.params.id) : null));
const editing = computed(() => Boolean(groupId.value));
const orgAdmin = computed(() => userStore.isAdmin && !userStore.isPlatformAdmin);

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
      )
      .refine(
        (value) => !orgAdmin.value || (value !== null && value > 0),
        t('groups.validation.parentRequired'),
      ),
    passwordHashMethod: z.enum(PASSWORD_HASH_METHODS),
    passwordMinLength: z.number().nullable(),
    passwordRequiredCharacters: z.array(z.enum(PASSWORD_CHARACTER_CLASSES)),
    requireInitialPasswordChange: z.boolean(),
  }).refine(({ parentId, passwordMinLength }) => !!parentId || (
    passwordMinLength !== null && Number.isInteger(passwordMinLength)
    && passwordMinLength >= DEFAULT_PASSWORD_MIN_LENGTH && passwordMinLength <= PASSWORD_MIN_LENGTH_LIMIT
  ), {
    message: t('groups.form.passwordMinLengthHint'),
    path: ['passwordMinLength'],
  });

type GroupFormValues = z.infer<ReturnType<typeof schema>>;

function createEmptyValues(): GroupFormValues {
  const parentId = queryParentId() || (orgAdmin.value ? userStore.managementGroupId ?? 0 : 0);
  return {
    allowBulkSshKeys: false,
    defaultApplicationId: null,
    defaultRoles: [],
    disableSignup: false,
    displayName: '',
    name: '',
    parentId,
    passwordHashMethod: 'bcrypt',
    passwordMinLength: DEFAULT_PASSWORD_MIN_LENGTH,
    passwordRequiredCharacters: requiredPasswordCharacters(),
    requireInitialPasswordChange: true,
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
    passwordHashMethod: group.passwordHashMethod ?? 'bcrypt',
    passwordMinLength: group.passwordMinLength ?? DEFAULT_PASSWORD_MIN_LENGTH,
    passwordRequiredCharacters: requiredPasswordCharacters(group.passwordRequiredCharacters),
    requireInitialPasswordChange: group.requireInitialPasswordChange ?? true,
  };
}

const form = useZodForm(schema, createEmptyValues());
const hashOptions = computed(() => [
  { label: t('groups.form.bcryptDefault'), value: 'bcrypt' },
  { label: 'PBKDF2-HMAC-SHA256', value: 'pbkdf2-sha256' },
  { label: 'PBKDF2-HMAC-SHA512', value: 'pbkdf2-sha512' },
  { label: t('groups.form.sha1Legacy'), value: 'pbkdf2-sha1' },
]);
const passwordRules = computed(() => ['length', ...form.model.passwordRequiredCharacters]);

function updatePasswordRules(values: Array<number | string>) {
  form.model.passwordRequiredCharacters = requiredPasswordCharacters(values);
}

const groupTree = ref<TreeOption[]>([]);
const applicationOptions = ref<SelectOption[]>([]);
const loading = ref(false);
const saving = ref(false);

async function loadGroupTree(): Promise<void> {
  try {
    const groups = await getGroupTreeApi(userStore.isPlatformAdmin ? null : userStore.managementGroupId);
    groupTree.value = toGroupTreeOptions(groups ?? [], userStore.isPlatformAdmin);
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
      ...(!values.parentId ? {
        passwordHashMethod: values.passwordHashMethod,
        passwordMinLength: values.passwordMinLength ?? DEFAULT_PASSWORD_MIN_LENGTH,
        passwordRequiredCharacters: values.passwordRequiredCharacters,
        requireInitialPasswordChange: values.requireInitialPasswordChange,
      } : {}),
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

          <NFormItem v-if="userStore.isPlatformAdmin && !form.model.parentId" :label="t('groups.form.defaultApplication')">
            <NSelect
              v-model:value="form.model.defaultApplicationId"
              :options="applicationOptions"
              clearable
              filterable
              :placeholder="t('ui.placeholderSelect')"
            />
          </NFormItem>

          <NFormItem v-if="userStore.isPlatformAdmin && !form.model.parentId" :label="t('groups.form.disableSignup')">
            <NSwitch v-model:value="form.model.disableSignup" />
          </NFormItem>

          <template v-if="userStore.isPlatformAdmin && !form.model.parentId">
            <NFormItem :label="t('groups.form.requireInitialPasswordChange')" :feedback="t('groups.form.requireInitialPasswordChangeHint')">
              <NSwitch v-model:value="form.model.requireInitialPasswordChange" :aria-label="t('groups.form.requireInitialPasswordChange')" />
            </NFormItem>
            <NFormItem
              :feedback="form.feedback('passwordMinLength') ?? t('groups.form.passwordMinLengthHint')"
              :label="t('groups.form.passwordPolicy')"
              :validation-status="form.status('passwordMinLength')"
            >
              <NCheckboxGroup
                class="group-password-rules"
                :aria-label="t('groups.form.passwordPolicy')"
                :value="passwordRules"
                @update:value="updatePasswordRules"
              >
                <div class="group-password-rules__length">
                  <NCheckbox value="length" aria-disabled="true" disabled>{{ t('groups.form.passwordMinLength') }}</NCheckbox>
                  <NInputNumber
                    v-model:value="form.model.passwordMinLength"
                    :input-props="{ 'aria-label': t('groups.form.passwordMinLength') }"
                    :min="DEFAULT_PASSWORD_MIN_LENGTH"
                    :max="PASSWORD_MIN_LENGTH_LIMIT"
                    :precision="0"
                    @update:value="form.clearError('passwordMinLength')"
                  />
                </div>
                <NCheckbox v-for="rule in PASSWORD_CHARACTER_CLASSES" :key="rule" :value="rule">
                  {{ passwordCharacterRequirement(rule) }}
                </NCheckbox>
              </NCheckboxGroup>
            </NFormItem>
            <NFormItem
              :label="t('groups.form.passwordHashMethod')"
              :feedback="t('groups.form.passwordHashHint')"
            >
              <NSelect
                v-model:value="form.model.passwordHashMethod"
                :aria-label="t('groups.form.passwordHashMethod')"
                :options="hashOptions"
              />
            </NFormItem>
          </template>
          <NFormItem v-else :label="t('groups.form.passwordPolicy')">
            {{ t('groups.form.inheritPasswordPolicy') }}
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
              :default-expanded-keys="[userStore.managementGroupId ?? 0]"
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

<style scoped>
.group-password-rules {
  display: grid;
  justify-items: start;
  gap: 8px;
}

.group-password-rules__length {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.group-password-rules__length .n-input-number {
  width: 100px;
}
</style>
