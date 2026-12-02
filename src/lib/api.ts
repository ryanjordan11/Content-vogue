export type Role = 'CLIENT' | 'CREATOR' | 'ADMIN';

export interface SessionUser {
  id: string;
  email: string;
  name: string;
  role: Role;
  mfaEnabled: boolean;
  mfaVerified?: boolean;
  publicKeyJwk?: string | null;
  unlockedAssetIds?: string[];
}

export interface Capabilities {
  stripeConfigured: boolean;
  paypalConfigured: boolean;
  s3Configured: boolean;
  adminPasscodeConfigured: boolean;
  adminClaimAvailable: boolean;
}

export interface VaultEdition {
  id: string;
  creatorId: string;
  creatorName: string;
  title: string;
  slug: string;
  description: string;
  category: 'Editorial' | 'Wellness' | 'Masterclass' | 'Archive';
  tags: string[];
  priceCents: number;
  currency: string;
  isFree: boolean;
  isHipaaPhi: boolean;
  status: string;
  coverImageUrl: string;
  originalFileName: string;
  mimeType: string;
  fileSizeBytes: number;
  sha256Checksum: string;
  createdAt: string;
}

export interface NotificationItem {
  id: string;
  title: string;
  message: string;
  type: string;
  read: boolean;
  actionUrl: string | null;
  createdAt: string;
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  token: string | null = null
): Promise<T> {
  const headers = new Headers(options.headers);
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (options.body && !(options.body instanceof Blob) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(path, { ...options, headers });
  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`) as Error & {
      status?: number;
    };
    err.status = res.status;
    throw err;
  }
  return data;
}
