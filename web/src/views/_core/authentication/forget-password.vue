<script lang="ts" setup>
import type { Group } from '@/types/models';

import { computed, onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import {
  NButton,
  NForm,
  NFormItem,
  NInput,
  NResult,
  NSpin,
  useMessage,
} from 'naive-ui';
import { z } from 'zod';

import { sendForgetPasswordLinkApi } from '@/api';
import Captcha from '@/components/Captcha.vue';
import { useZodForm } from '@/composables/use-zod-form';
import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';
import { useAuthFormStyles } from '@/login-config';

defineOptions({ name: 'ForgetPassword' });

/**
 * 找回密码：向账号绑定邮箱发送重置链接。
 * 支持 :groupName 路由参数，品牌配置与验证码提供商来自群组的默认应用。
 */
const authStore = useAuthStore();
const route = useRoute();
const router = useRouter();
const message = useMessage();

const groupName = ref('built-in');
const group = ref<Group | null>(null);
const loadingGroup = ref(true);
const loadError = ref('');
const loading = ref(false);

const application = computed(() => group.value?.defaultApplication ?? null);

const captchaProvider = computed(
  () => (application.value?.providers ?? []).find((item) => item.type === 'Captcha') ?? null,
);

const { buttonStyle, inputStyle } = useAuthFormStyles();

const schema = () =>
  z.object({
    destination: z
      .string()
      .min(1, t('auth.emailTip'))
      .email(t('validation.email')),
  });

const form = useZodForm(schema, { destination: '' });

const captchaRef = ref<InstanceType<typeof Captcha> | null>(null);
const captchaId = ref('');
const captchaCode = ref('');

function goLogin() {
  const requested = typeof route.params.groupName === 'string' ? route.params.groupName : null;
  void router.push(requested
    ? { name: 'LoginGroup', params: { groupName: requested } }
    : { name: 'Login' });
}

async function sendResetLink() {
  if (loading.value) return;
  if (!application.value) {
    message.error(t('auth.forgetPage.groupNoDefaultApplication'));
    return;
  }

  loading.value = true;
  try {
    await sendForgetPasswordLinkApi({
      applicationId: application.value.id,
      captchaCode: captchaCode.value,
      captchaId: captchaId.value,
      destination: form.model.destination,
    });
    message.success(t('auth.forgetPage.sendSuccess'));
  } catch {
    // 请求层已提示；下次打开弹窗再取新图，不让额外的刷新请求阻塞重试。
  } finally {
    captchaId.value = '';
    captchaCode.value = '';
    loading.value = false;
  }
}

async function handleSubmit() {
  if (loading.value) return;
  if (!form.validate()) return;

  if (captchaProvider.value) {
    captchaRef.value?.showPopupCaptcha(() => void sendResetLink(), {});
    return;
  }

  await sendResetLink();
}

onMounted(async () => {
  const requested = typeof route.params.groupName === 'string' ? route.params.groupName : undefined;
  groupName.value = requested ?? 'built-in';

  try {
    const loaded = await authStore.loadGroupApplication(requested);
    group.value = loaded;
    if (!loaded?.defaultApplication) {
      loadError.value = t('auth.forgetPage.groupNoDefaultApplication');
      return;
    }
    groupName.value = loaded.name || groupName.value;
  } catch {
    loadError.value = t('auth.forgetPage.groupLoadFailed');
  } finally {
    loadingGroup.value = false;
  }
});
</script>

<template>
  <div class="forget">
    <div class="forget__head">
      <h1 class="forget__title">{{ t('auth.forgetPassword') }}</h1>
      <p class="forget__subtitle">{{ t('auth.forgetPasswordTip') }}</p>
    </div>

    <div v-if="loadingGroup" class="forget__loading">
      <NSpin size="large" />
    </div>

    <NResult
      v-else-if="loadError"
      status="error"
      :title="t('auth.forgetPage.loadErrorTitle')"
      :description="loadError"
    >
      <template #footer>
        <NButton @click="goLogin">{{ t('auth.backToLogin') }}</NButton>
      </template>
    </NResult>

    <template v-else>
      <NForm class="forget__form" label-placement="top" @submit.prevent @keyup.enter="handleSubmit">
        <NFormItem
          :feedback="form.feedback('destination')"
          :show-label="false"
          :validation-status="form.status('destination')"
        >
          <NInput
            v-model:value="form.model.destination"
            placeholder="example@example.com"
            :size="'large'"
            :style="inputStyle"
            @update:value="form.clearError('destination')"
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
          {{ t('auth.forgetPage.sendLink') }}
        </NButton>
      </NForm>

      <Captcha
        v-if="captchaProvider"
        ref="captchaRef"
        v-model:captcha-id="captchaId"
        v-model:value="captchaCode"
        :application-id="application?.id"
        :provider="captchaProvider"
      />

      <div class="forget__links">
        <RouterLink :to="`/auth/login/${groupName}`">
          {{ t('auth.backToLogin') }}
        </RouterLink>
      </div>
    </template>
  </div>
</template>

<style lang="scss" scoped>
.forget {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.forget__head {
  text-align: center;
}

.forget__title {
  margin: 0;
  color: var(--app-text);
  font-size: 20px;
  font-weight: 600;
}

.forget__subtitle {
  margin: 6px 0 0;
  color: var(--app-text-muted);
  font-size: 12px;
  line-height: 1.6;
}

.forget__loading {
  display: flex;
  justify-content: center;
  padding: 48px 0;
}

.forget__form {
  display: flex;
  flex-direction: column;
}

.forget__links {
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
