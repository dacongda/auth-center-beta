import { t } from '@/locales';

const scripts = new Map<string, Promise<void>>();

/** 同页并发加载共用请求。网络错误、超时或未暴露所需 API 时允许再次加载。 */
export function loadScript(url: string, ready?: () => boolean): Promise<void> {
  if (ready?.()) return Promise.resolve();
  const existing = scripts.get(url);
  if (existing) return existing;

  const script = document.createElement('script');
  script.src = url;
  const request = new Promise<void>((resolve, reject) => {
    const fail = () => reject(new Error(t('error.scriptLoadFailed', { url })));
    const timeout = window.setTimeout(fail, 15_000);
    script.onload = () => {
      window.clearTimeout(timeout);
      if (!ready || ready()) resolve();
      else fail();
    };
    script.onerror = () => {
      window.clearTimeout(timeout);
      fail();
    };
    document.head.append(script);
  }).catch((error) => {
    scripts.delete(url);
    script.remove();
    throw error;
  });
  scripts.set(url, request);
  return request;
}
