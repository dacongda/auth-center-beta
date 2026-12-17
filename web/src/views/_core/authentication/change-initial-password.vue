<script lang="ts" setup>
import { computed, onBeforeUnmount, ref } from 'vue';
import { useRouter } from 'vue-router';

import { NButton, NForm, NFormItem, NInput, NPopover, NResult, NSpace, useMessage, useThemeVars } from 'naive-ui';
import { z } from 'zod';

import { changeInitialPasswordApi } from '@/api';
import AppIcon from '@/components/AppIcon.vue';
import { useZodForm } from '@/composables/use-zod-form';
import { t } from '@/locales';
import { useAuthFormStyles } from '@/login-config';
import { useAuthStore } from '@/stores/auth';
import { checkPasswordRequirements, passwordPolicyRule, passwordPolicySchema } from '@/utils/password-policy';

const authStore = useAuthStore();
const router = useRouter();
const message = useMessage();
const themeVars = useThemeVars();
const { buttonStyle, inputStyle } = useAuthFormStyles();
const loading = ref(false);
const showPasswordRequirements = ref(false);
const requestError = ref('');
const passwordRule = passwordPolicyRule(() => authStore.initialPasswordChange);

const form = useZodForm(() => z.object({
  password: passwordPolicySchema(authStore.initialPasswordChange),
  confirmPassword: z.string().min(1, t('auth.passwordTip')),
}).refine((data) => data.password === data.confirmPassword, {
  message: t('auth.passwordAgainTip'),
  path: ['confirmPassword'],
}), { password: '', confirmPassword: '' });

const requirements = computed(() => checkPasswordRequirements(form.model.password, authStore.initialPasswordChange));

function goLogin() {
  return router.replace(authStore.initialPasswordChange?.loginLocation ?? { name: 'Login' });
}

async function handleSubmit() {
  const request = authStore.initialPasswordChange;
  if (!request || loading.value || !form.validate()) return;

  loading.value = true;
  requestError.value = '';
  try {
    await changeInitialPasswordApi({ passwordChangeId: request.id, newPassword: form.model.password });
    if (authStore.initialPasswordChange !== request) return;
    form.reset();
    message.success(t('auth.initialPasswordChange.success'));
    await goLogin();
  } catch (error) {
    requestError.value = error instanceof Error ? error.message : t('error.requestFailed');
  } finally {
    loading.value = false;
  }
}

onBeforeUnmount(() => { authStore.initialPasswordChange = null; });
</script>

<template>
  <div class="initial-password">
    <NResult
      v-if="!authStore.initialPasswordChange"
      status="error"
      :title="t('auth.initialPasswordChange.expiredTitle')"
      :description="t('auth.initialPasswordChange.expiredDescription')"
    >
      <template #footer>
        <NButton @click="goLogin">{{ t('auth.backToLogin') }}</NButton>
      </template>
    </NResult>

    <template v-else>
      <h1>{{ t('auth.initialPasswordChange.title') }}</h1>
      <p>{{ t('auth.initialPasswordChange.description') }}</p>
      <NForm :model="form.model" label-placement="top" @submit.prevent="handleSubmit">
        <NFormItem :label="t('auth.initialPasswordChange.newPassword')" path="password" :rule="passwordRule" :feedback="form.feedback('password')" :validation-status="form.status('password')">
          <NPopover :show="showPasswordRequirements && !loading" placement="bottom-start" trigger="manual" style="pointer-events: none">
            <template #trigger>
              <NInput
                v-model:value="form.model.password"
                :disabled="loading"
                :input-props="{ 'aria-label': t('auth.initialPasswordChange.newPassword'), 'aria-describedby': showPasswordRequirements ? 'initial-password-requirements' : undefined, autocomplete: 'new-password' }"
                :placeholder="t('auth.initialPasswordChange.newPassword')"
                :style="inputStyle"
                show-password-on="mousedown"
                type="password"
                @focus="showPasswordRequirements = true"
                @blur="showPasswordRequirements = false"
                @update:value="form.clearError('password')"
              />
            </template>
            <ul id="initial-password-requirements" class="initial-password__requirements">
              <li v-for="requirement in requirements" :key="requirement.key">
                <span role="img" :aria-label="t(requirement.met ? 'auth.passwordPolicy.met' : 'auth.passwordPolicy.unmet')">
                  <AppIcon :icon="requirement.met ? 'check' : 'close'" :color="requirement.met ? themeVars.successColor : themeVars.errorColor" />
                </span>
                <span>{{ requirement.text }}</span>
              </li>
            </ul>
          </NPopover>
        </NFormItem>
        <NFormItem :label="t('auth.confirmPassword')" :feedback="form.feedback('confirmPassword')" :validation-status="form.status('confirmPassword')">
          <NInput
            v-model:value="form.model.confirmPassword"
            :disabled="loading"
            :input-props="{ 'aria-label': t('auth.confirmPassword'), autocomplete: 'new-password' }"
            :placeholder="t('auth.confirmPassword')"
            :style="inputStyle"
            show-password-on="mousedown"
            type="password"
            @update:value="form.clearError('confirmPassword')"
          />
        </NFormItem>
        <p v-if="requestError" class="initial-password__error" role="alert">{{ requestError }}</p>
        <NSpace vertical>
          <NButton :loading="loading" :style="buttonStyle" attr-type="submit" block type="primary">
            {{ t('auth.initialPasswordChange.submit') }}
          </NButton>
          <NButton :disabled="loading" block @click="goLogin">{{ t('auth.backToLogin') }}</NButton>
        </NSpace>
      </NForm>
    </template>
  </div>
</template>

<style scoped>
.initial-password h1 {
  margin: 0;
  font-size: 20px;
}
.initial-password__requirements {
  list-style: none;
  margin: 0;
  padding: 0;
}
.initial-password__requirements li {
  display: flex;
  align-items: center;
  gap: 0.5em;
}
.initial-password__requirements [role='img'] {
  display: flex;
  flex-shrink: 0;
}
.initial-password__error {
  color: var(--n-feedback-text-color-error, #d03050);
}
</style>
