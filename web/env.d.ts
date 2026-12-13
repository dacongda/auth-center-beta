/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** 应用标题，用于浏览器标题与品牌名兜底 */
  readonly VITE_APP_TITLE: string;
  /** 应用命名空间，用于 localStorage key 前缀隔离 */
  readonly VITE_APP_NAMESPACE: string;
  /** 部署基础路径 */
  readonly VITE_BASE: string;
  /** dev server 端口 */
  readonly VITE_PORT?: string;
  /** 接口基础地址，默认 /api，可被覆盖为绝对地址 */
  readonly VITE_API_BASE_URL: string;
  /** 登录页配置 JSON 地址，默认 /login-config.json（后端以后可直接实现该接口） */
  readonly VITE_LOGIN_CONFIG_URL?: string;
  /** dev server 代理目标（后端地址） */
  readonly VITE_PROXY_TARGET?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
