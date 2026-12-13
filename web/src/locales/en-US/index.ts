import type { MessageSchema } from '../zh-CN';

import account from './account';
import applications from './applications';
import app from './app';
import auth from './auth';
import certs from './certs';
import dashboard from './dashboard';
import feedback from './feedback';
import loginConfig from './login-config';
import nav from './nav';
import sessions from './sessions';
import users from './users';
import validation from './validation';

/**
 * English message tree.
 * Each domain module is typed against its Chinese counterpart, so a missing or extra
 * key fails `pnpm typecheck` instead of silently falling back to Chinese at runtime.
 */
const enUS = {
  ...app,
  ...nav,
  ...feedback,
  ...validation,
  ...auth,
  ...dashboard,
  ...account,
  ...users,
  ...applications,
  ...certs,
  ...sessions,
  ...loginConfig,
};

const typedEnUS: MessageSchema = enUS;

export default typedEnUS;
