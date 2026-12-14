/** Workspace (landing page after sign-in). */
import type zhCN from '../zh-CN/dashboard';

const enUS: typeof zhCN = {
  dashboard: {
    currentApplication: 'Current application',
    fields: {
      group: 'Group',
      loginApplication: 'Sign-in application',
      name: 'Name',
      role: 'Business roles',
      userId: 'User ID',
      username: 'Username',
    },
    greeting: {
      afternoon: 'Good afternoon',
      evening: 'Good evening',
      forenoon: 'Good morning',
      lateNight: 'Working late',
      morning: 'Good morning',
      noon: 'Good afternoon',
    },
    hero: {
      defaultName: 'User',
      title: '{greeting}, {name}',
    },
    listSeparator: ', ',
    loginMethod: {
      code: 'Verification code',
      passkey: 'Passkey',
      password: 'Password',
      thirdParty: 'Third-party',
    },
    role: {
      admin: 'Organization administrator',
      platformAdmin: 'Platform administrator',
      user: 'Standard user',
    },
    sections: {
      accountInfo: 'Account information',
      recentSessions: 'Recent sign-ins',
      securityOk: 'Your account security setup is complete',
      securityTips: 'Security tips',
      shortcuts: 'Shortcuts',
      viewAllSessions: 'All sessions',
    },
    sessions: {
      empty: 'No sign-in records yet',
      expiresAt: 'Expires {time}',
    },
    shortcuts: {
      passwordSecurity: 'Password & security',
      thirdPartySignIn: 'Third-party sign-in',
    },
    stats: {
      email: 'Email',
      emailHint: 'No email linked yet',
      mfa: 'Multi-factor authentication',
      mfaDisabled: 'Not enabled',
      mfaEnabled: '{count} / 3 enabled',
      mfaHintEnabled: 'Multi-factor authentication is enabled',
      mfaHintSuggested: 'Enable it to protect against password leaks',
      passkey: 'Passkey',
      passkeyCount: '{count} registered',
      passkeyHint: 'Sign in without a password using biometrics',
      phone: 'Phone',
      phoneHint: 'No phone number linked yet',
      unbound: 'Not linked',
      unverified: 'Unverified',
      verified: 'Verified',
    },
    tips: {
      accountDisabled: 'Your account is disabled. Please contact an administrator.',
      addPasskey: 'Add a passkey',
      bindEmail: 'Link an email',
      bindPhone: 'Link a phone number',
      emailUnbound: 'No email linked, so email verification codes are unavailable',
      emailUnverified: 'Your email is linked but not verified',
      enableMfa: 'Turn on MFA',
      noMfa: 'Multi-factor authentication is not enabled',
      noPasskey: 'No passkey yet. Add one to enable passwordless sign-in',
      phoneUnbound: 'No phone number linked, so SMS codes are unavailable',
      phoneUnverified: 'Your phone number is linked but not verified',
      verifyEmail: 'Verify your email',
      verifyPhone: 'Verify your phone number',
    },
  },
};

export default enUS;
