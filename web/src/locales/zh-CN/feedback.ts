/** 请求层与全局提示里的错误文案（组件外使用）。 */
export default {
  error: {
    badRequest: '请求参数有误',
    conflict: '数据冲突',
    forbidden: '没有访问权限',
    gateway: '网关异常',
    network: '网络异常',
    notFound: '接口不存在',
    rateLimited: '操作过于频繁，请稍后再试',
    requestFailed: '请求失败',
    scriptLoadFailed: '脚本加载失败：{url}',
    server: '服务端异常',
    timeout: '请求超时，请稍后重试',
    unauthorized: '登录已失效，请重新登录',
    unavailable: '服务暂不可用',
  },
};
