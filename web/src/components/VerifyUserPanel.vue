<script lang="ts" setup>
import { ref } from 'vue';

import { NButton, NInput, NSpace } from 'naive-ui';

import { createAssertionApi, getAssertionOptionsApi, verifyUserApi } from '@/api';
import AppIcon from '@/components/AppIcon.vue';
import { t } from '@/locales';
import { useUserStore } from '@/stores/user';
import { toast } from '@/utils/toast';
import { coerceToArrayBuffer, coerceToBase64Url } from '@/utils/web-authn';

/**
 * 敏感操作前的身份二次校验：密码或通行密钥。
 * 校验通过后抛出 verifyId，由调用方携带到正式请求里。
 */
const props = withDefaults(defineProps<{ type?: string }>(), { type: '' });
const emit = defineEmits<{ afterVerifyUser: [verifyId: string] }>();

const userStore = useUserStore();

const authMode = ref<'Passkey' | 'Password'>('Password');
const password = ref('');
const loading = ref(false);

async function verifyByPasskey(): Promise<boolean> {
  const { options, optionId } = await getAssertionOptionsApi({
    // 用户信息还没加载时不要传空串（后端会把空串当成「指定了不存在的用户」）
    id: userStore.userInfo?.userId || undefined,
  });

  const publicKey = {
    ...options,
    allowCredentials: (options.allowCredentials ?? []).map((item) => ({
      ...item,
      id: coerceToArrayBuffer(item.id, 'credentialId'),
    })),
    challenge: coerceToArrayBuffer(options.challenge, 'challenge'),
  } as unknown as PublicKeyCredentialRequestOptions;

  const credential = (await navigator.credentials.get({ publicKey })) as
    | null
    | PublicKeyCredential;
  if (!credential) {
    toast.error(t('auth.verifyUser.operationCanceled'));
    return false;
  }

  const response = credential.response as AuthenticatorAssertionResponse;
  const data = {
    extensions: credential.getClientExtensionResults(),
    id: credential.id,
    rawId: coerceToBase64Url(credential.rawId),
    response: {
      authenticatorData: coerceToBase64Url(response.authenticatorData),
      clientDataJSON: coerceToBase64Url(response.clientDataJSON),
      signature: coerceToBase64Url(response.signature),
      userHandle: response.userHandle
        ? coerceToBase64Url(response.userHandle)
        : null,
    },
    type: credential.type,
  };

  const { webAuthLoginId } = await createAssertionApi({
    authType: 'verify',
    cacheOptionId: optionId,
    requestValue: data,
  });
  password.value = webAuthLoginId;
  return true;
}

async function onVerify() {
  loading.value = true;
  try {
    if (authMode.value === 'Passkey') {
      try {
        const ok = await verifyByPasskey();
        if (!ok) return;
      } catch {
        // 取消 / 设备不支持 / 断言失败都要给用户明确反馈，否则点了「验证」像是没反应
        toast.error(t('auth.verifyUser.passkeyFailed'));
        return;
      }
    }

    const { verifyId } = await verifyUserApi({
      groupName: ' ',
      loginMethod: authMode.value,
      name: userStore.userInfo?.userId,
      password: password.value,
      type: props.type,
    });
    emit('afterVerifyUser', verifyId ?? '');
  } finally {
    loading.value = false;
  }
}
</script>

<template>
  <div class="verify-panel">
    <div v-if="authMode === 'Password'" class="verify-panel__field">
      <div class="app-hint">{{ t('auth.verifyUser.passwordHint') }}</div>
      <NInput v-model:value="password" show-password-on="mousedown" type="password" />
    </div>

    <NSpace v-else align="center" class="verify-panel__passkey" justify="center" vertical>
      <AppIcon icon="key" :size="56" />
      <p>{{ t('auth.verifyUser.passkeyHint') }}</p>
    </NSpace>

    <NButton block class="mt-2" :loading="loading" type="primary" @click="onVerify">
      {{ t('auth.verifyUser.verify') }}
    </NButton>

    <div class="verify-panel__switch">
      <NButton v-if="authMode !== 'Passkey'" text type="primary" @click="authMode = 'Passkey'">
        {{ t('auth.verifyUser.usePasskey') }}
      </NButton>
      <NButton v-else text type="primary" @click="authMode = 'Password'">
        {{ t('auth.verifyUser.usePassword') }}
      </NButton>
    </div>
  </div>
</template>

<style lang="scss" scoped>
.verify-panel__field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.verify-panel__passkey {
  padding: 12px 0;
  color: var(--app-text-muted);
}

.verify-panel__switch {
  margin-top: 10px;
  text-align: center;
}
</style>
