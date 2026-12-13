import type { ApplicationDetail } from './models';

/** 当前登录用户信息（GET /api/user/info） */
export interface UserInfo {
  id: string;
  userId: string;
  username: string;
  realName: string;
  avatar?: null | string;
  roles: string[];
  loginApplication?: ApplicationDetail | null;
}

/** 角色常量 */
export const RoleEnum = {
  ADMIN: 'admin',
  USER: 'user',
} as const;
