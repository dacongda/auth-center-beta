import { computed, ref, watch } from 'vue';
import { defineStore } from 'pinia';
import { z } from 'zod';

import { http } from '@/api/client';
import { useAccessStore } from '@/stores/access';
import { useUserStore } from '@/stores/user';
import { getRouter } from '@/utils/router';

const paymentSchema = z.object({
  key: z.literal('payment'),
  enabled: z.boolean(),
  version: z.number().int().safe().nonnegative(),
  installed: z.boolean(),
  ready: z.boolean(),
  online: z.boolean().optional(),
  passwordReady: z.boolean(),
  totpReady: z.boolean(),
  canChange: z.boolean(),
});

interface FeatureChange {
  enabled: boolean;
  version: number;
  reason: string;
  totp: string;
}

/** 仅保留当前会话最近一次服务端确认的状态。 */
export const useFeaturesStore = defineStore('features', () => {
  const access = useAccessStore();
  const user = useUserStore();
  const payment = ref<z.infer<typeof paymentSchema> | null>(null);
  const paymentReady = computed(() => user.isPlatformAdmin && !!payment.value?.enabled
    && payment.value.installed && payment.value.ready);
  let pending: AbortController | undefined;

  function clear() {
    pending?.abort();
    payment.value = null;
  }

  watch([() => access.accessToken, () => user.userInfo?.userId, () => user.isPlatformAdmin], clear, { flush: 'sync' });
  watch(paymentReady, ready => {
    if (!ready && getRouter().hasRoute('Payment')) getRouter().removeRoute('Payment');
  }, { flush: 'sync' });

  async function refresh(change?: FeatureChange, checkOnline = false) {
    if (!user.isPlatformAdmin || !access.accessToken) return null;
    pending?.abort();
    pending = new AbortController();
    const { signal } = pending;
    try {
      const data = change
        ? await http.put<unknown>('/system/features/payment', change, { signal })
        : await http.get<unknown>('/system/features', { signal, timeout: 5000, params: checkOnline ? { checkOnline } : undefined });
      if (signal.aborted) return null;
      const item = !change && Array.isArray(data) ? data.find(row => row?.key === 'payment') : change ? data : null;
      const result = paymentSchema.safeParse(item);
      payment.value = result.success ? result.data : null;
    } catch {
      if (signal.aborted) return null;
      payment.value = null;
    }
    return payment.value;
  }

  return { clear, payment, paymentReady, refresh };
});
