<script lang="ts" setup>
import { computed, ref } from 'vue';
import { useRouter } from 'vue-router';

import { NAlert, NButton, NInput, NSpace, NText, useMessage } from 'naive-ui';

import { createCredentialApi, createOptionsApi, updateCredentialNameApi } from '@/api';
import AppIcon from '@/components/AppIcon.vue';
import AppPage from '@/components/AppPage.vue';
import { t } from '@/locales';
import { coerceToArrayBuffer, coerceToBase64Url } from '@/utils/web-authn';

defineOptions({ name: 'AddPasskey' });

/**
 * 添加通行密钥：createOptions → navigator.credentials.create → createCredential，
 * 注册成功后让用户命名，保存名称后回到账户安全的通行密钥列表。
 */
const router = useRouter();
const message = useMessage();

const loading = ref(false);
const generated = ref(false);
const createdId = ref('');
const credentialName = ref('');

const passkeySupported = computed(() => {
  const secure
    = window.location.protocol === 'https:'
      || ['127.0.0.1', 'localhost'].includes(window.location.hostname);
  return secure && Boolean(navigator.credentials);
});

async function addPasskey() {
  if (!passkeySupported.value) {
    message.error(t('account.passkey.unsupportedShort'));
    return;
  }

  loading.value = true;
  try {
    const { options, optionId } = await createOptionsApi();

    const excludeSource = Array.isArray(options.excludeCredentials)
      ? (options.excludeCredentials as { id: string; transports?: string[]; type?: string }[])
      : [];
    const publicKey = {
      ...options,
      challenge: coerceToArrayBuffer(options.challenge, 'challenge'),
      excludeCredentials: excludeSource.map((item) => ({
        ...item,
        id: coerceToArrayBuffer(item.id, 'exclude credential id'),
      })),
      user: {
        ...options.user,
        id: coerceToArrayBuffer(options.user.id, 'user id'),
      },
    } as unknown as PublicKeyCredentialCreationOptions;

    let credential: Credential | null = null;
    try {
      credential = await navigator.credentials.create({ publicKey });
    } catch {
      message.error(t('account.passkey.cancelled'));
      return;
    }
    if (!credential) {
      message.error(t('account.passkey.createFailed'));
      return;
    }

    const pk = credential as PublicKeyCredential;
    const response = pk.response as AuthenticatorAttestationResponse;
    const created = await createCredentialApi({
      cacheOptionId: optionId ?? '',
      requestValue: {
        extensions: pk.getClientExtensionResults(),
        id: pk.id,
        rawId: coerceToBase64Url(pk.rawId),
        response: {
          attestationObject: coerceToBase64Url(response.attestationObject),
          clientDataJSON: coerceToBase64Url(response.clientDataJSON),
          transports: response.getTransports(),
        },
        type: pk.type,
      },
    });

    createdId.value = String(created?.id ?? '');
    credentialName.value = String(created?.name ?? '');
    generated.value = true;
    message.success(t('account.passkey.createdTip'));
  } catch {
    message.error(t('account.passkey.createFailed'));
  } finally {
    loading.value = false;
  }
}

function returnToPasskeys() {
  return router.replace({ name: 'EditAccount', params: { path: 'SafeInfo' } });
}

async function savePasskeyName() {
  const name = credentialName.value.trim();
  if (!name) {
    message.error(t('account.passkey.nameRequired'));
    return;
  }
  if (!createdId.value) {
    message.error(t('account.passkey.missingInfo'));
    return;
  }

  loading.value = true;
  try {
    await updateCredentialNameApi({
      id: createdId.value,
      name,
      publicKey: '',
      userId: '',
    });
    message.success(t('account.passkey.addSuccess'));
    await returnToPasskeys();
  } catch {
    message.error(t('account.passkey.saveNameFailed'));
  } finally {
    loading.value = false;
  }
}
</script>

<template>
  <AppPage :title="t('account.passkey.addTitle')">
    <div class="passkey">
      <section class="app-card passkey__card">
        <div class="passkey__icon">
          <AppIcon icon="key" :size="44" />
        </div>
        <h3 class="passkey__title">{{ t('account.passkey.createTitle') }}</h3>

        <template v-if="passkeySupported">
          <p class="app-hint passkey__desc">
            {{ t('account.passkey.supportedDesc') }}
          </p>
        </template>
        <NAlert v-else type="warning" :bordered="false">
          {{ t('account.passkey.unsupportedDesc') }}
        </NAlert>

        <p class="app-hint passkey__desc">
          {{ generated ? t('account.passkey.namingHint') : t('account.passkey.intro') }}
        </p>

        <template v-if="generated">
          <NText strong>{{ t('account.passkey.nameLabel') }}</NText>
          <NInput
            v-model:value="credentialName"
            :placeholder="t('account.passkey.namePlaceholder')"
          />
          <NSpace justify="end">
            <NButton :disabled="loading" secondary @click="returnToPasskeys">
              {{ t('account.passkey.keepDefaultName') }}
            </NButton>
            <NButton :loading="loading" type="primary" @click="savePasskeyName">
              {{ t('common.confirm') }}
            </NButton>
          </NSpace>
        </template>
        <template v-else>
          <NButton
            block
            :disabled="!passkeySupported"
            :loading="loading"
            type="primary"
            @click="addPasskey"
          >
            {{ t('account.passkey.create') }}
          </NButton>
        </template>
      </section>
    </div>
  </AppPage>
</template>

<style lang="scss" scoped>
.passkey {
  display: flex;
  justify-content: center;
  padding-top: 24px;
}

.passkey__card {
  display: flex;
  width: 100%;
  max-width: 560px;
  flex-direction: column;
  gap: 14px;
  padding: 28px;
}

.passkey__icon {
  display: flex;
  justify-content: center;
  color: var(--app-text);
}

.passkey__title {
  margin: 0;
  color: var(--app-text);
  font-size: 16px;
  font-weight: 600;
  text-align: center;
}

.passkey__desc {
  margin: 0;
  line-height: 1.6;
}
</style>
