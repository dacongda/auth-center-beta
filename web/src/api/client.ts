import type { AxiosError, AxiosInstance, AxiosRequestConfig } from 'axios';

import type { ApiResponse } from '@/types/api';

import axios from 'axios';

import { t } from '@/locales';
import { useAccessStore } from '@/stores/access';
import { toast } from '@/utils/toast';

/** 业务/网络错误统一异常，便于调用方 catch 后区分 */
export class ApiError extends Error {
  public readonly code: number;
  /**
   * 业务错误时后端 `data` 里的原始载荷。
   * 部分接口（如 Excel 导入）会把逐行失败明细放在 code!=0 的 data 里，
   * 调用方需要它才能展示明细。
   */
  public readonly payload: unknown;

  constructor(message: string, code: number, payload?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
    this.payload = payload;
  }
}

/** HTTP 状态码 → i18n key（请求发生时再翻译，语言切换后新请求即为新语言） */
const STATUS_MESSAGE_KEY: Record<number, string> = {
  400: 'error.badRequest',
  403: 'error.forbidden',
  404: 'error.notFound',
  409: 'error.conflict',
  429: 'error.rateLimited',
  500: 'error.server',
  502: 'error.gateway',
  503: 'error.unavailable',
};

/**
 * 未授权回调：由 bootstrap 注入（避免 api 层反向依赖 auth store 造成循环引用）。
 * 默认行为只是打日志，真实实现会清空登录态并跳转登录页。
 */
let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: () => void): void {
  unauthorizedHandler = handler;
}

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api';

/**
 * 公开收银台接口（/pay/*，含相对与绝对 URL）不使用管理端凭据。
 * 同浏览器已登录管理员时，避免公开页面额外触发后端会话/权限查询。
 */
export function isPublicPayUrl(config: AxiosRequestConfig): boolean {
  const raw = (config.url ?? '').trim();
  if (!raw) return false;
  let pathname: string;
  try {
    if (/^[a-z][a-z\d+\-.]*:/i.test(raw) || raw.startsWith('//')) {
      pathname = new URL(raw, 'http://localhost').pathname;
    } else {
      const base = (config.baseURL ?? '').replace(/\/+$/, '');
      pathname = new URL(`${base}/${raw.replace(/^\/+/, '')}`, 'http://localhost').pathname;
    }
  } catch {
    return false;
  }
  return /(?:^|\/)pay(?:\/|$)/i.test(pathname);
}

function createClient(baseURL: string): AxiosInstance {
  const instance = axios.create({
    baseURL,
    timeout: 30_000,
    // 同源部署无需携带凭据；跨域部署请在后端放开 CORS 后再置为 true
    withCredentials: false,
  });

  instance.interceptors.request.use((config) => {
    if (isPublicPayUrl(config)) return config;
    const accessStore = useAccessStore();
    if (accessStore.accessToken) {
      config.headers.Authorization = accessStore.accessToken;
    }
    return config;
  });

  instance.interceptors.response.use(
    (response) => {
      const body = response.data as ApiResponse | unknown;
      // 后端统一外壳 { code, data, message }；非外壳响应（如静态文件）原样返回
      if (body && typeof body === 'object' && 'code' in (body as ApiResponse)) {
        const result = body as ApiResponse;
        if (result.code === 0) {
          // 脱壳后返回业务 data，由下面的 http.* 统一断言成 T
          return result.data as never;
        }
        const msg = result.message || t('error.requestFailed');
        toast.error(msg);
        return Promise.reject(new ApiError(msg, result.code, result.data));
      }
      return body as never;
    },
    (error: AxiosError<{ code?: number; message?: string; error?: string }>) => {
      if (axios.isCancel(error)) return Promise.reject(error);
      const status = error.response?.status ?? -1;

      if (status === 401) {
        unauthorizedHandler?.();
        return Promise.reject(new ApiError(t('error.unauthorized'), 401));
      }

      const data = error.response?.data;
      const statusKey = STATUS_MESSAGE_KEY[status];
      const message
        = data?.message
          || data?.error
          || (statusKey ? t(statusKey) : '')
          || (error.code === 'ECONNABORTED' ? t('error.timeout') : '')
          || error.message
          || t('error.network');

      toast.error(message);
      return Promise.reject(new ApiError(message, status));
    },
  );

  return instance;
}

export const request = createClient(API_BASE_URL);

/** 带类型的快捷方法，返回已解包的业务数据 */
export const http = {
  delete<T>(url: string, config?: AxiosRequestConfig): Promise<T> {
    return request.delete(url, config) as unknown as Promise<T>;
  },
  get<T>(url: string, config?: AxiosRequestConfig): Promise<T> {
    return request.get(url, config) as unknown as Promise<T>;
  },
  post<T>(url: string, data?: unknown, config?: AxiosRequestConfig): Promise<T> {
    return request.post(url, data, config) as unknown as Promise<T>;
  },
  put<T>(url: string, data?: unknown, config?: AxiosRequestConfig): Promise<T> {
    return request.put(url, data, config) as unknown as Promise<T>;
  },
  upload<T>(url: string, formData: FormData, config?: AxiosRequestConfig): Promise<T> {
    return request.post(url, formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
      ...config,
    }) as unknown as Promise<T>;
  },
};
