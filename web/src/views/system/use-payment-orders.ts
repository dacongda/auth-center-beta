import type { DataTableColumns } from 'naive-ui';

import { computed, h, reactive, ref } from 'vue';
import { NTag } from 'naive-ui';
import { z } from 'zod';

import { t } from '@/locales';
import { formatAmount } from '@/utils/currency';
import { formatDateTime } from '@/utils/format';

export const orderSchema = z.object({
  orderNo: z.string(),
  appOrderNo: z.string().nullish(),
  buyerId: z.string().nullish(),
  transactionId: z.string().nullish(),
  applicationId: z.number().int(),
  applicationName: z.string().nullish(),
  mode: z.string(),
  subject: z.string(),
  amountMinor: z.number(),
  currency: z.string(),
  status: z.string(),
  providerId: z.number().int().nullish(),
  providerName: z.string().nullish(),
  channel: z.string().nullish(),
  paidAt: z.string().nullish(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
type PaymentOrder = z.infer<typeof orderSchema>;

export function usePaymentOrders(refresh: () => void, channelName: (row: { channel: string }) => string) {
  const items = ref<PaymentOrder[]>([]);
  const total = ref(0);
  const page = ref(1);
  const pageSize = ref(20);
  const search = ref('');
  const status = ref<string | null>(null);
  const params = computed(() => ({
    page: page.value, pageSize: pageSize.value,
    status: status.value || undefined, search: search.value.trim() || undefined,
  }));

  function query() {
    page.value = 1;
    refresh();
  }

  const pagination = computed(() => ({
    page: page.value,
    pageSize: pageSize.value,
    itemCount: total.value,
    showSizePicker: true,
    pageSizes: [20, 50, 100],
    onUpdatePage: (value: number) => { page.value = value; refresh(); },
    onUpdatePageSize: (value: number) => { pageSize.value = value; query(); },
  }));

  const statusOptions = computed(() => [
    { label: t('pay.statusPending'), value: 'PENDING' },
    { label: t('pay.statusPaying'), value: 'PAYING' },
    { label: t('pay.statusPaid'), value: 'PAID' },
    { label: t('pay.statusFailed'), value: 'FAILED' },
    { label: t('pay.statusExpired'), value: 'EXPIRED' },
    { label: t('pay.statusCancelled'), value: 'CANCELLED' },
  ]);

  const columns = computed<DataTableColumns<PaymentOrder>>(() => [
    { key: 'orderNo', title: t('payment.orderNo'), minWidth: 210 },
    { key: 'appOrderNo', title: t('payment.appOrderNo'), minWidth: 150, render: row => row.appOrderNo || '—' },
    { key: 'applicationName', title: t('payment.application'), minWidth: 130, render: row => row.applicationName || '—' },
    { key: 'buyerId', title: t('payment.buyerId'), minWidth: 160, render: row => row.buyerId || '—' },
    { key: 'subject', title: t('pay.subject'), minWidth: 150 },
    {
      key: 'mode', title: t('payment.mode'), width: 120,
      render: row => row.mode === 'APP' ? t('payment.appMode') : t('payment.productMode'),
    },
    { key: 'amount', title: t('payment.amount'), width: 120, render: row => formatAmount(row.amountMinor, row.currency) },
    {
      key: 'status', title: t('payment.orderStatus'), width: 120,
      render: row => h(NTag, {
        size: 'small', type: row.status === 'PAID' ? 'success'
          : row.status === 'PENDING' || row.status === 'PAYING' ? 'warning' : 'default',
      }, () => statusOptions.value.find(option => option.value === row.status)?.label ?? row.status),
    },
    {
      key: 'provider', title: t('payment.provider'), minWidth: 150,
      render: row => row.providerName && row.channel
        ? `${row.providerName} (${channelName({ channel: row.channel })})` : row.providerName || '—',
    },
    { key: 'transactionId', title: t('payment.transactionId'), minWidth: 180, render: row => row.transactionId || '—' },
    { key: 'createdAt', title: t('payment.createdAt'), width: 180, render: row => formatDateTime(row.createdAt) },
    { key: 'paidAt', title: t('payment.paidAt'), width: 180, render: row => row.paidAt ? formatDateTime(row.paidAt) : '—' },
  ]);

  return reactive({ items, total, search, status, params, query, pagination, statusOptions, columns });
}
