<script lang="ts" setup>
import { computed, onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import {
  NButton,
  NForm,
  NFormItem,
  NInput,
  NResult,
  useMessage,
} from 'naive-ui';
import { z } from 'zod';

import { resetPasswordApi } from '@/api';
import { useZodForm } from '@/composables/use-zod-form';
import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';
import { useAuthFormStyles } from '@/login-config';

defineOptions({ name: 'ConfirmForgetPassword' });

/**
 * 重置密码：从邮件链接的 ?token= 读取重置令牌，提交新密码后跳回登录页。
 * 群组名来自路由 :groupName，用于登录跳转与品牌恢复。
 */
const authStore = useAuthStore();
const route = useRoute();
const router = useRouter();
const message = useMessage();

const groupName = ref((route.params.groupName as string) || 'built-in');
const loading = ref(false);

const token = computed(() => {
  const raw = route.query.token;
  return typeof raw === 'string' ? raw : '';
});

const { buttonStyle, inputStyle } = useAuthFormStyles();

const schema = () =>
  z
    .object({
      confirmPassword: z.string().min(1, t('auth.passwordTip')),
      // 后端 ResetPassword 强制「至少 8 字符且不超过 72 字节」，前端提前拦掉
      password: z.string().min(8, t('auth.confirmPage.passwordMinLength'))
        .refine((value) => value.trim().length > 0, t('auth.passwordTip'))
        .refine((value) => new TextEncoder().encode(value).length <= 72, t('validation.passwordMaxBytes')),
    })
    .refine((data) => data.password === data.confirmPassword, {
      message: t('auth.passwordAgainTip'),
      path: ['confirmPassword'],
    });

const form = useZodForm(schema, { confirmPassword: '', password: '' });

/** 沿用五项实时提示，不将字符种类作为额外的提交限制。 */
const passwordStrength = computed(() => {
  const password = form.model.password;
  if (!password) return undefined;
  const score = [
    password.length >= 8,
    /[a-z]/.test(password),
    /[A-Z]/.test(password),
    /\d/.test(password),
    /[^a-zA-Z0-9]/.test(password),
  ].filter(Boolean).length;
  return t('validation.passwordStrength', { score });
});

function goLogin() {
  void router.push({ name: 'LoginGroup', params: { groupName: groupName.value } });
}

async function handleSubmit() {
  if (loading.value) return;
  if (!form.validate()) return;
  if (!token.value) {
    message.error(t('auth.confirmPage.invalidToken'));
    return;
  }

  loading.value = true;
  try {
    await resetPasswordApi({
      password: form.model.password,
      resetToken: token.value,
    });
    message.success(t('auth.confirmPage.resetSuccess'));
    await router.push({ name: 'LoginGroup', params: { groupName: groupName.value } });
  } catch {
    // 请求层已统一提示
  } finally {
    loading.value = false;
  }
}

onMounted(async () => {
  // 重置只依赖邮件里的令牌；这里补齐登录页品牌配置，失败不阻断重置
  try {
    const group = await authStore.loadGroupApplication(groupName.value);
    if (group?.name) groupName.value = group.name;
  } catch {
    // 品牌信息非关键
  }
});
</script>

<template>
  <div class="confirm-forget">
    <div class="confirm-forget__head">
      <h1 class="confirm-forget__title">{{ t('auth.resetPassword') }}</h1>
      <p class="confirm-forget__subtitle">{{ t('auth.confirmPage.subtitle') }}</p>
    </div>

    <NResult
      v-if="!token"
      status="error"
      :title="t('auth.confirmPage.invalidLinkTitle')"
      :description="t('auth.confirmPage.invalidLinkDesc')"
    >
      <template #footer>
        <NButton @click="goLogin">{{ t('auth.backToLogin') }}</NButton>
      </template>
    </NResult>

    <template v-else>
      <NForm class="confirm-forget__form" label-placement="top" @submit.prevent @keyup.enter="handleSubmit">
        <NFormItem
          :feedback="form.feedback('password') ?? passwordStrength"
          :show-label="false"
          :validation-status="form.status('password')"
        >
          <NInput
            v-model:value="form.model.password"
            :placeholder="t('auth.password')"
            :size="'large'"
            :style="inputStyle"
            show-password-on="mousedown"
            type="password"
            @update:value="form.clearError('password')"
          />
        </NFormItem>

        <NFormItem
          :feedback="form.feedback('confirmPassword')"
          :show-label="false"
          :validation-status="form.status('confirmPassword')"
        >
          <NInput
            v-model:value="form.model.confirmPassword"
            :placeholder="t('auth.confirmPassword')"
            :size="'large'"
            :style="inputStyle"
            show-password-on="mousedown"
            type="password"
            @update:value="form.clearError('confirmPassword')"
          />
        </NFormItem>

        <NButton
          :loading="loading"
          :style="buttonStyle"
          block
          size="large"
          type="primary"
          @click="handleSubmit"
        >
          {{ t('common.reset') }}
        </NButton>
      </NForm>

      <div class="confirm-forget__links">
        <RouterLink :to="`/auth/login/${groupName}`">
          {{ t('auth.backToLogin') }}
        </RouterLink>
      </div>
    </template>
  </div>
</template>

<style lang="scss" scoped>
.confirm-forget {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.confirm-forget__head {
  text-align: center;
}

.confirm-forget__title {
  margin: 0;
  color: var(--app-text);
  font-size: 20px;
  font-weight: 600;
}

.confirm-forget__subtitle {
  margin: 6px 0 0;
  color: var(--app-text-muted);
  font-size: 12px;
}

.confirm-forget__form {
  display: flex;
  flex-direction: column;
}

.confirm-forget__links {
  display: flex;
  justify-content: center;
  color: var(--app-text-muted);
  font-size: 12px;

  a {
    color: var(--app-text);
    text-decoration: underline;
  }
}
</style>
