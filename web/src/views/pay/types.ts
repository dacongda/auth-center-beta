export interface PayProvider {
  id: number;
  name: string;
  displayName: string;
  channel: string;
}

export interface PayProduct {
  publicId: string;
  name: string;
  description: string;
  amountMinor: number;
  currency: string;
  defaultReturnMode?: string;
  providers: PayProvider[];
}

export interface PayOrderCreated {
  orderNo: string;
  checkoutUrl: string;
  expiresAt: string;
}

export interface PayCheckout {
  orderNo: string;
  subject: string;
  description: string;
  amountMinor: number;
  currency: string;
  status: string;
  providerId: number | null;
  providerName?: string | null;
  providers: PayProvider[];
  redirectUrl?: string | null;
  qrCode?: string | null;
  returnMode?: string;
  state?: string;
  mode?: string;
  returnUrl?: string;
  hasReturnUrl?: boolean;
}

export interface PayAttempt {
  status?: string;
  redirectUrl?: string | null;
  qrCode?: string | null;
  reference?: string | null;
}

export interface PayResult {
  status: string;
  paid: boolean;
  redirectUrl?: string | null;
  returnMode?: string;
  paidAt?: string | null;
  notificationPending: boolean;
  notificationTimedOut?: boolean;
  mode?: string;
  returnUrl?: string;
  hasReturnUrl?: boolean;
}
