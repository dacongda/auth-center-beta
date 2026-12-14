<script lang="ts" setup>
import type { Group, User } from '@/types/models';

import { computed, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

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

import { addUserApi, getGroupTreeApi, getUserApi, updateUserApi } from '@/api';
import AppPage from '@/components/AppPage.vue';
import { useZodForm } from '@/composables/use-zod-form';
import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';
import { useUserStore } from '@/stores/user';
import { businessRoles, getFlatGroupTree, getGroupPath, getInheritedRoles, isBusinessRole } from '@/utils/group';

import { toGroupTreeOptions } from './group-tree';

/**
 * 用户新增 / 编辑共用。
 * 字段包括编号、用户名、密码（编辑时可选）、邮箱、手机号、管理员、角色组、
 * 归属群组、继承角色（只读），并按后端模型补充「禁用账号」(isForbidden)。
 */
defineOptions({ name: 'EditUser' });

const route = useRoute();
const router = useRouter();
const message = useMessage();
const userStore = useUserStore();

const userId = computed(() => (route.params.id ? String(route.params.id) : null));
const editing = computed(() => Boolean(userId.value));

const groups = ref<Group[]>([]);
const groupTree = computed(() => toGroupTreeOptions(groups.value, userStore.isPlatformAdmin));
const groupFlat = computed(() => getFlatGroupTree(groups.value));

/** schema 用工厂函数：每次校验时构建，提示文案跟随当前语言 */
const schema = () =>
  z
    .object({
      email: z
        .string()
        .trim()
        .refine(
          (value) => value === '' || /^[^\s@]+@[^\s@]+$/.test(value),
          t('users.validation.email'),
        ),
      groupId: z.number().nullable().refine(
        (id) => userStore.isPlatformAdmin
          || (id !== null && id > 0 && groupFlat.value.some((group) => group.id === id)),
        t('users.validation.groupRequired'),
      ),
      id: z.string().trim().min(1, t('users.validation.idRequired')),
      isAdmin: z.boolean(),
      isForbidden: z.boolean(),
      name: z.string().trim().min(1, t('users.validation.nameRequired')),
      password: z.string(),
      phone: z.string(),
      roles: z.array(z.string()).refine((roles) => roles.every(isBusinessRole), t('users.validation.businessRole')),
    })
    .superRefine((value, context) => {
      if ((!editing.value || value.password !== '') && !value.password.trim()) {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          message: t('users.validation.passwordRequired'),
          path: ['password'],
        });
      }
    });

type UserFormValues = z.infer<ReturnType<typeof schema>>;

function createEmptyValues(): UserFormValues {
  return {
    email: '',
    groupId: userStore.managementGroupId,
    id: '',
    isAdmin: false,
    isForbidden: false,
    name: '',
    password: '',
    phone: '',
    roles: [],
  };
}

function toFormValues(user: User): UserFormValues {
  return {
    email: user.email ?? '',
    groupId: user.groupId ?? null,
    id: user.id,
    isAdmin: Boolean(user.isAdmin),
    isForbidden: Boolean(user.isForbidden),
    name: user.name,
    password: '',
    phone: user.phone ?? '',
    roles: businessRoles(user.personalRoles ?? user.roles),
  };
}

const form = useZodForm(schema, createEmptyValues());

const inheritRoles = computed(() => getInheritedRoles(getGroupPath(groupFlat.value, form.model.groupId)));
const loading = ref(false);
const saving = ref(false);

async function loadGroupTree(): Promise<void> {
  try {
    groups.value = await getGroupTreeApi(userStore.managementGroupId);
  } catch {
    groups.value = [];
  }
}

async function loadForm(): Promise<void> {
  loading.value = true;
  form.clearError();
  try {
    if (userId.value) {
      const user = await getUserApi({ id: userId.value });
      form.reset(toFormValues(user));
    } else {
      form.reset(createEmptyValues());
    }
  } catch {
    // 无法读取该用户时，不显示可能属于前一个用户的编辑表单。
    await router.replace({ name: 'Users' });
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
      email: values.email.trim() || null,
      groupId: values.groupId,
      isAdmin: values.isAdmin,
      isForbidden: values.isForbidden,
      name: values.name.trim(),
      phone: values.phone.trim() || null,
      roles: businessRoles(values.roles),
    };
    if (userId.value) {
      const result = await updateUserApi({ ...payload, id: userId.value,
        ...(values.password !== '' ? { newPassword: values.password } : {}),
      });
      // 修改「自己」的安全信息时后端会吊销全部会话，必须按提示重新登录
      if (result?.requireReLogin) {
        message.warning(t('users.form.securityChanged'));
        await useAuthStore().logoutLocal(false);
        return;
      }
      message.success(t('common.success'));
      await router.push({ name: 'Users' });
    } else {
      await addUserApi({
        ...payload,
        id: values.id.trim(),
        password: values.password,
      });
      message.success(t('common.success'));
      await router.push({ name: 'Users' });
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
  void loadForm();
});

// AddUser / EditUser 共用同一路由组件，参数变化时重新加载
watch(userId, () => {
  void loadForm();
});
</script>

<template>
  <AppPage :title="editing ? t('users.form.editTitle') : t('users.form.addTitle')">
    <template #extra>
      <NButton @click="router.back()">{{ t('users.form.back') }}</NButton>
    </template>

    <NCard>
      <NSpin :show="loading">
        <NForm label-placement="left" label-width="120">
          <NFormItem
            :feedback="form.feedback('id')"
            :validation-status="form.status('id')"
            :label="t('users.form.id')"
          >
            <NInput
              v-model:value="form.model.id"
              :disabled="editing"
              :placeholder="t('users.form.idPlaceholder')"
              @update:value="() => form.clearError('id')"
            />
          </NFormItem>

          <NFormItem
            :feedback="form.feedback('name')"
            :validation-status="form.status('name')"
            :label="t('users.form.name')"
          >
            <NInput
              v-model:value="form.model.name"
              :placeholder="t('users.form.namePlaceholder')"
              @update:value="() => form.clearError('name')"
            />
          </NFormItem>

          <NFormItem
            :feedback="form.feedback('password')"
            :validation-status="form.status('password')"
            :label="t('users.form.password')"
          >
            <NInput
              v-model:value="form.model.password"
              :input-props="{ autocomplete: 'new-password' }"
              :placeholder="editing ? t('users.form.resetPasswordHint') : t('users.form.passwordPlaceholder')"
              show-password-on="mousedown"
              type="password"
              @update:value="() => form.clearError('password')"
            />
          </NFormItem>

          <NFormItem
            :feedback="form.feedback('email')"
            :validation-status="form.status('email')"
            :label="t('users.form.email')"
          >
            <NInput
              v-model:value="form.model.email"
              :placeholder="t('users.form.emailPlaceholder')"
              @update:value="() => form.clearError('email')"
            />
          </NFormItem>

          <NFormItem :label="t('users.form.phone')">
            <NInput v-model:value="form.model.phone" :placeholder="t('users.form.phonePlaceholder')" />
          </NFormItem>

          <NFormItem :label="t('users.form.isAdmin')" :feedback="t('users.form.adminHint')">
            <NSwitch v-model:value="form.model.isAdmin" />
          </NFormItem>

          <NFormItem :label="t('users.form.isForbidden')">
            <NSwitch v-model:value="form.model.isForbidden" />
          </NFormItem>

          <NFormItem
            :label="t('users.form.roles')"
            :feedback="form.feedback('roles') ?? t('users.form.rolesHint')"
            :validation-status="form.status('roles')"
          >
            <NSelect
              v-model:value="form.model.roles"
              filterable
              multiple
              :placeholder="t('users.form.rolesPlaceholder')"
              tag
              @update:value="() => form.clearError('roles')"
            />
          </NFormItem>

          <NFormItem
            :label="t('users.form.groupId')"
            :feedback="form.feedback('groupId')"
            :required="!userStore.isPlatformAdmin"
            :validation-status="form.status('groupId')"
          >
            <NTreeSelect
              v-model:value="form.model.groupId"
              :clearable="userStore.isPlatformAdmin"
              :default-expanded-keys="[userStore.managementGroupId ?? 0]"
              :options="groupTree"
              children-field="children"
              filterable
              key-field="id"
              label-field="name"
              :placeholder="t('ui.placeholderSelect')"
              @update:value="() => form.clearError('groupId')"
            />
          </NFormItem>

          <NFormItem :label="t('users.form.inheritRoles')">
            <NSelect
              :value="inheritRoles"
              disabled
              multiple
              :placeholder="t('users.form.inheritRolesPlaceholder')"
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
