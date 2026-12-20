import { http } from './client';

/** 图形验证码返回结构（captchaImg 为 base64 png） */
export interface CaptchaInfo {
  captchaId?: string;
  captchaImg?: string;
  [key: string]: unknown;
}

/** 获取图形验证码 */
export function getCaptchaApi(params: { applicationId?: number; [key: string]: unknown }) {
  return http.get<CaptchaInfo>('/captcha/getCaptcha', { params });
}
