<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue';
import { NButton, NCard, NEmpty, NFlex, NH2, NInput, NPopconfirm, NSpin, useMessage } from 'naive-ui';

import { addMySshKeyApi, deleteMySshKeyApi, getMySshKeysApi, renameMySshKeyApi, type AccountSshKey } from '@/api';
import { t } from '@/locales';

const keys = ref<AccountSshKey[]>([]);
const draft = ref('');
const draftName = ref('');
const editingId = ref<number | null>(null);
const editedName = ref('');
const maxNameLength = 100;
const fileInput = ref<HTMLInputElement | null>(null);
const busy = ref(false);
const loadFailed = ref(false);
const message = useMessage();
let active = true;

function publicKeyLine(text: string) {
  const line = text.trim();
  return /^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))[ \t]+[A-Za-z0-9+/]+=*(?:[ \t]+[^\r\n]*)?$/.test(line)
    && !/PRIVATE KEY-----/i.test(line) ? line : '';
}

async function load() {
  busy.value = true;
  try {
    keys.value = await getMySshKeysApi();
    loadFailed.value = false;
  } catch {
    loadFailed.value = true;
  } finally {
    busy.value = false;
  }
}

async function importFile(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = '';
  if (!file) return;
  busy.value = true;
  try {
    const line = /\.pub$/i.test(file.name) && file.size <= 64 * 1024 && publicKeyLine(await file.text());
    draft.value = line || '';
    if (!line) message.error(t('account.sshKeys.invalid'));
  } catch {
    draft.value = '';
    message.error(t('account.sshKeys.invalid'));
  } finally {
    busy.value = false;
  }
}

async function add() {
  const line = publicKeyLine(draft.value);
  if (!line) return message.error(t('account.sshKeys.invalid'));
  busy.value = true;
  try {
    await addMySshKeyApi(line, draftName.value.trim() || undefined);
    draft.value = '';
    draftName.value = '';
    if (active) {
      message.success(t('common.success'));
      await load();
    }
  } catch {
    // The HTTP client displays server errors; keep the draft available for correction.
  } finally {
    busy.value = false;
  }
}

function keyName(key: AccountSshKey) {
  return key.name?.trim() || key.publicKey.split(/\s+/).slice(2).join(' ');
}

function startRename(key: AccountSshKey) {
  editedName.value = key.name || '';
  editingId.value = key.id;
}

async function saveName(key: AccountSshKey) {
  const name = editedName.value.trim();
  if (!name || name.length > maxNameLength || busy.value) return;
  busy.value = true;
  try {
    await renameMySshKeyApi(key.id, name);
    key.name = name;
    editingId.value = null;
    message.success(t('common.success'));
  } catch {
    // Keep the edit open; the HTTP client displays the error.
  } finally {
    busy.value = false;
  }
}

async function remove(id: number) {
  busy.value = true;
  try {
    await deleteMySshKeyApi(id);
    keys.value = keys.value.filter(key => key.id !== id);
    message.success(t('common.success'));
  } catch {
    // The HTTP client displays server errors; keep the key in the list.
  } finally {
    busy.value = false;
  }
}

onMounted(load);
onBeforeUnmount(() => { active = false; });
</script>

<template>
  <NFlex class="m-6" vertical>
    <NH2>{{ t('account.edit.tabs.sshKeys') }}</NH2>
    <div>{{ t('account.sshKeys.hint') }}</div>
    <NInput v-model:value="draft" type="textarea" :disabled="busy" :input-props="{ 'aria-label': t('account.edit.tabs.sshKeys'), spellcheck: false }" placeholder="ssh-ed25519 AAAA…" />
    <NInput v-model:value="draftName" :disabled="busy" :maxlength="maxNameLength" :placeholder="t('account.sshKeys.optionalName')" :input-props="{ 'aria-label': t('account.sshKeys.optionalName') }" />
    <NFlex>
      <input ref="fileInput" type="file" accept=".pub" hidden @change="importFile" />
      <NButton :disabled="busy" @click="fileInput?.click()">{{ t('account.sshKeys.import') }}</NButton>
      <NButton :disabled="busy || !draft.trim()" type="primary" @click="add">{{ t('account.sshKeys.add') }}</NButton>
    </NFlex>

    <NSpin :show="busy">
      <NFlex v-if="loadFailed" align="center">
        {{ t('account.sshKeys.loadFailed') }}
        <NButton size="small" :disabled="busy" @click="load">{{ t('common.refresh') }}</NButton>
      </NFlex>
      <NEmpty v-else-if="!busy && !keys.length" :description="t('account.sshKeys.empty')" />
      <NFlex v-else vertical>
        <NCard v-for="key in keys" :key="key.id" size="small" class="ssh-key">
          <NFlex v-if="editingId === key.id" vertical>
            <NInput v-model:value="editedName" :disabled="busy" :maxlength="maxNameLength" :placeholder="t('account.sshKeys.name')" :input-props="{ 'aria-label': t('account.sshKeys.name') }" @keyup.enter="saveName(key)" />
            <NFlex>
              <NButton size="small" :disabled="busy || !editedName.trim()" type="primary" @click="saveName(key)">{{ t('common.save') }}</NButton>
              <NButton size="small" :disabled="busy" @click="editingId = null">{{ t('common.cancel') }}</NButton>
            </NFlex>
          </NFlex>
          <NFlex v-else justify="space-between" align="center">
            <strong>{{ keyName(key) || key.publicKey.split(' ')[0] }}</strong>
            <NFlex>
              <NButton size="small" :disabled="busy" @click="startRename(key)">{{ t('account.sshKeys.rename') }}</NButton>
              <NPopconfirm @positive-click="remove(key.id)">
                <template #trigger><NButton size="small" :disabled="busy" type="error" secondary>{{ t('common.delete') }}</NButton></template>
                {{ t('account.sshKeys.removeConfirm', { fingerprint: key.fingerprint }) }}
              </NPopconfirm>
            </NFlex>
          </NFlex>
          <code>{{ key.publicKey.split(' ')[0] }} · {{ key.fingerprint }}</code>
          <div><time :datetime="key.createdAt">{{ new Date(key.createdAt).toLocaleString() }}</time></div>
        </NCard>
      </NFlex>
    </NSpin>
  </NFlex>
</template>

<style scoped>
.ssh-key { overflow-wrap: anywhere; }
</style>
