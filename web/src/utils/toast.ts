import type { MessageApi } from 'naive-ui';

/**
 * 组件外的全局提示桥。
 *
 * 视图内请直接使用 Naive UI 的 `useMessage()` / `useDialog()`（App.vue 已挂好 Provider）；
 * store、请求拦截器这类拿不到组件实例的地方，使用本模块的 `toast`。
 * 实例由 App.vue 中的 <ToastBridge /> 在挂载时注入；注入前调用会安全降级为 console。
 */

let messageApi: MessageApi | null = null;

export interface ToastBridgeApis {
  message: MessageApi;
}

/** 由 ToastBridge 组件在 setup 中调用 */
export function installToast(apis: ToastBridgeApis): void {
  messageApi = apis.message;
}

export function uninstallToast(): void {
  messageApi = null;
}

function fallback(level: string, content: string, rest: unknown[]) {
  // 挂载前（或测试环境）没有 Provider 实例，退化为控制台输出
  console.warn(`[toast:${level}]`, content, ...rest);
}

/** 统一提示入口，签名对齐 Naive UI 的 message.* */
export const toast = {
  error(content: string, options?: Record<string, unknown>) {
    if (messageApi) messageApi.error(content, options as never);
    else fallback('error', content, [options]);
  },
  info(content: string, options?: Record<string, unknown>) {
    if (messageApi) messageApi.info(content, options as never);
    else fallback('info', content, [options]);
  },
  loading(content: string, options?: Record<string, unknown>) {
    if (messageApi) messageApi.loading(content, options as never);
    else fallback('loading', content, [options]);
  },
  success(content: string, options?: Record<string, unknown>) {
    if (messageApi) messageApi.success(content, options as never);
    else fallback('success', content, [options]);
  },
  warning(content: string, options?: Record<string, unknown>) {
    if (messageApi) messageApi.warning(content, options as never);
    else fallback('warning', content, [options]);
  },
};
