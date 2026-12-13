import type { Ref } from 'vue';

import type { PageResult } from '@/types/api';

import { computed, onMounted, ref } from 'vue';

import { t } from '@/locales';

export interface TableQuery {
  page: number;
  pageSize: number;
  sortBy?: string;
  sortOrder?: 'asc' | 'desc';
}

export type TableFetcher<T, E = Record<string, unknown>> = (
  query: TableQuery & E,
) => Promise<PageResult<T> | null | undefined>;

export interface UseTableOptions<T, E = Record<string, unknown>> {
  /** 数据请求函数，签名与后端分页接口一致 */
  fetcher: TableFetcher<T, E>;
  /** 每页条数，默认 20 */
  pageSize?: number;
  /** 是否在 onMounted 时自动加载，默认 true */
  immediate?: boolean;
  /** 额外查询条件（如当前选中的群组），调用 reload/query 时求值 */
  extra?: () => E;
}

export interface UseTableReturn<T> {
  data: Ref<T[]>;
  loading: Ref<boolean>;
  page: Ref<number>;
  pageSize: Ref<number>;
  total: Ref<number>;
  /** 直接交给 NDataTable 的 pagination */
  pagination: Ref<Record<string, unknown>>;
  /** 按当前页刷新 */
  query: () => Promise<void>;
  /** 回到第一页刷新 */
  reload: () => Promise<void>;
  /** 远程排序回调，绑定到 @update:sorter */
  handleSorter: (sorter: { columnKey?: string; order?: 'ascend' | 'descend' | false }) => void;
  reset: () => Promise<void>;
}

/**
 * 列表页最小封装：分页 + 远程排序 + loading。
 * 不做列定义、不做插槽、不做请求缓存 —— 那些交给页面本身，保持直白。
 */
export function useTable<T, E = Record<string, unknown>>(
  options: UseTableOptions<T, E>,
): UseTableReturn<T> {
  const data = ref([]) as Ref<T[]>;
  const loading = ref(false);
  const page = ref(1);
  const pageSize = ref(options.pageSize ?? 20);
  const total = ref(0);
  const sortBy = ref<string | undefined>();
  const sortOrder = ref<'asc' | 'desc' | undefined>();
  let queryId = 0;

  /** 分页总数文案：独立成 computed，语言或总数变化时都会重算 */
  const totalText = computed(() =>
    t('common.totalItems', { count: total.value }),
  );

  const pagination = computed<Record<string, unknown>>(() => ({
    itemCount: total.value,
    onChange: (value: number) => {
      page.value = value;
      void query();
    },
    onUpdatePageSize: (value: number) => {
      pageSize.value = value;
      page.value = 1;
      void query();
    },
    page: page.value,
    pageSize: pageSize.value,
    pageSizes: [10, 20, 30, 50, 100, 200],
    prefix: () => totalText.value,
    showSizePicker: true,
    showQuickJumper: true,
  }));

  async function query(): Promise<void> {
    // 快速切换页码或群组时，只允许最后一次查询更新表格和导出数据。
    const id = ++queryId;
    loading.value = true;
    try {
      const extra = options.extra?.() ?? ({} as E);
      const result = await options.fetcher({
        page: page.value,
        pageSize: pageSize.value,
        sortBy: sortBy.value,
        sortOrder: sortOrder.value,
        ...extra,
      });
      if (id !== queryId) return;
      data.value = result?.items ?? [];
      total.value = result?.total ?? 0;
      if (!total.value) page.value = 1;
    } catch {
      // 请求层已提示失败，不能继续显示或导出上个页码/筛选条件下的数据。
      if (id !== queryId) return;
      data.value = [];
      total.value = 0;
      page.value = 1;
    } finally {
      if (id === queryId) loading.value = false;
    }
  }

  async function reload(): Promise<void> {
    page.value = 1;
    await query();
  }

  async function reset(): Promise<void> {
    sortBy.value = undefined;
    sortOrder.value = undefined;
    await reload();
  }

  function handleSorter(sorter: {
    columnKey?: string;
    order?: 'ascend' | 'descend' | false;
  }): void {
    if (!sorter?.order) {
      sortBy.value = undefined;
      sortOrder.value = undefined;
    } else {
      sortBy.value = String(sorter.columnKey ?? '');
      sortOrder.value = sorter.order === 'ascend' ? 'asc' : 'desc';
    }
    void reload();
  }

  if (options.immediate !== false) {
    onMounted(() => {
      void query();
    });
  }

  return {
    data,
    handleSorter,
    loading,
    page,
    pageSize,
    pagination,
    query,
    reload,
    reset,
    total,
  };
}
