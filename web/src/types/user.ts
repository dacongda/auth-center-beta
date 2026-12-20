import type { ApplicationDetail } from './models';

/** 当前登录用户信息（GET /api/user/info） */
export interface UserInfo {
  id: string;
  userId: string;
  username: string;
  realName: string;
  avatar?: null | string;
  roles: string[];
  /** 仅供平台管理员发现可选入口，不作为授权依据。 */
  paymentEnabled?: boolean;
  /** 仅组织管理员有管理范围，值为其直属顶级群组 ID。 */
  managementGroupId?: number | null;
  loginApplication?: ApplicationDetail | null;
}

/** 系统角色，不可作为个人或群组的业务角色。 */
export const RoleEnum = {
  ADMIN: 'admin',
  PLATFORM_ADMIN: 'platform-admin',
  USER: 'user',
} as const;
