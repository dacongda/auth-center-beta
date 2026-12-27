/**
 * 后端数据模型（camelCase，与 ASP.NET Core 的默认 JSON 序列化一致）。
 * 仅声明前端实际用到的字段；后端新增字段不会破坏类型。
 */

export interface BaseModel {
  id?: number;
  createdAt?: string;
  updatedAt?: string;
}

export interface User extends Omit<BaseModel, 'id'> {
  id: string;
  name: string;
  avatar?: string | null;
  roles?: string[];
  personalRoles?: string[];
  isAdmin?: boolean;
  groupId?: number | null;
  group?: Group | null;
  email?: string | null;
  emailVerified?: boolean;
  phone?: string | null;
  phoneVerified?: boolean;
  preferredMfaType?: string;
  enableEmailMfa?: boolean;
  enablePhoneMfa?: boolean;
  enableTotpMfa?: boolean;
  forzenLoginUntil?: string | null;
  isForbidden?: boolean;
}

export interface PasswordPolicySettings {
  passwordMinLength?: number;
  passwordRequiredCharacters?: string[];
}

export const PASSWORD_HASH_METHODS = ['bcrypt', 'pbkdf2-sha256', 'pbkdf2-sha512', 'pbkdf2-sha1'] as const;

export interface Group extends BaseModel, PasswordPolicySettings {
  passwordHashMethod?: (typeof PASSWORD_HASH_METHODS)[number];
  name: string;
  allowBulkSshKeys?: boolean;
  displayName?: string;
  defaultRoles?: string[];
  disableSignup?: boolean;
  requireInitialPasswordChange?: boolean;
  parentId?: number;
  parentChain?: string;
  topId?: number | null;
  defaultApplicationId?: number | null;
  defaultApplication?: ApplicationDetail | null;
  children?: Group[];
  isLeaf?: boolean;
}

export interface Cert extends BaseModel {
  name: string;
  type: string;
  bitSize: number;
  cryptoAlgorithm: string;
  cryptoSHASize: number;
  certificate?: string | null;
  priviteKey?: string | null;
  distinguishedName?: string | null;
  issuer?: string | null;
  subject?: string | null;
  notAfter?: string | null;
  certFriendlyName?: string | null;
}

export interface UserInfoMap {
  id?: string;
  name?: string;
  preferredName?: string;
  email?: string;
  phone?: string;
}

export interface Provider extends BaseModel {
  name: string;
  displayName?: string;
  type: string;
  subType: string;
  faviconUrl?: string | null;
  clientId?: string | null;
  clientSecret?: string | null;
  hasClientSecret?: boolean;
  certId?: number | null;
  configureUrl?: string | null;
  authEndpoint?: string | null;
  tokenEndpoint?: string | null;
  userInfoEndpoint?: string | null;
  jwksEndpoint?: string | null;
  scopes?: string | null;
  tokenType?: string | null;
  userInfoMap?: UserInfoMap | null;
  subject?: string | null;
  body?: string | null;
  linkBody?: string | null;
  enableSSL?: boolean | null;
  port?: number | null;
  regionId?: string | null;
  sceneId?: string | null;
  domain?: string | null;
}

export interface ProviderItem {
  providerId: number;
  type?: string | null;
  rule?: string[];
}

export interface LoginMethod {
  name: string;
  rule: string;
}

export interface LoginFormSettingItem {
  style?: string | null;
  rule?: string | null;
  visible?: boolean | null;
}

export interface LoginFormSetting {
  /** 完整的逐应用登录外观（LoginConfig v1），旧记录可能没有这个字段。 */
  appearanceJson?: string | null;
  loginPanel?: LoginFormSettingItem | null;
  loginBackground?: LoginFormSettingItem | null;
  formLogo?: LoginFormSettingItem | null;
  input?: LoginFormSettingItem | null;
  loginButton?: LoginFormSettingItem | null;
  thirdPartLogin?: LoginFormSettingItem | null;
}

export interface ApplicationTheme {
  primaryColor?: string;
  radius?: string;
}

export interface SamlRedirect {
  issuer?: string;
  redirectUrl?: string;
}

export interface SamlAttribute {
  name?: string;
  nameFormat?: string;
  value?: string;
}

export interface GroupRoleRule {
  groupId: number;
  roles: string[];
}

export interface ApplicationDetail extends BaseModel {
  name?: string;
  displayName?: string;
  faviconUrl?: string | null;
  logoUrl?: string | null;
  logoDarkUrl?: string | null;
  enableAuthorizeConfirm?: boolean;
  failLoginLimit?: number;
  failLoginForzenMinute?: number;
  clientId?: string;
  clientSecret?: string;
  scopes?: string[];
  certId?: null | number;
  groupIds?: number[];
  groupRoleRules?: GroupRoleRule[];
  virtualGroupIds?: number[];
  redirectUrls?: string[];
  expiredSecond?: number;
  accessExpiredSecond?: number;
  samlAudiences?: string[];
  samlRedirects?: SamlRedirect[];
  samlAttributes?: SamlAttribute[];
  samlResponseCompress?: boolean;
  samlEncrypt?: boolean;
  loginMethods?: LoginMethod[];
  loginFormSetting?: LoginFormSetting | null;
  providerItems?: ProviderItem[];
  paymentVersion?: number;
  theme?: ApplicationTheme | null;
  cert?: Cert | null;
  providers?: Provider[];
}

export interface UserSession {
  sessionId: string;
  userId: string;
  loginType: string;
  loginMethod: string;
  loginApplication: string;
  loginVia: string;
  loginIp: string;
  expiredAt?: string;
}

export interface UserThirdpartInfo {
  providerId: number;
  userId: string;
  thirdPartUserId?: string;
  displayName?: string;
  provider?: Provider;
}

export interface WebAuthnCredential {
  id: string;
  name?: string;
  createdAt?: string;
  lastUsedAt?: string;
}
