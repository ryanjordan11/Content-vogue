import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { encryptServerEnvelope, sha256Hex } from './vault-crypto';

export type Role = 'CLIENT' | 'CREATOR' | 'ADMIN';
export type AssetStatus = 'DRAFT' | 'PUBLISHED' | 'ARCHIVED';
export type PaymentProvider = 'STRIPE' | 'PAYPAL' | 'FREE' | 'ADMIN_GRANT';
export type OrderStatus = 'PENDING' | 'COMPLETED' | 'FAILED' | 'REFUNDED';
export type AnalyticsEventType = 'VIEW' | 'SEARCH' | 'CHECKOUT_START' | 'PURCHASE' | 'DOWNLOAD';
export type NotificationType = 'SECURITY' | 'PAYMENT' | 'VAULT' | 'SYSTEM';

export interface UserRecord {
  id: string;
  email: string;
  name: string;
  passwordHash: string;
  role: Role;
  isSuspended: boolean;
  mfaEnabled: boolean;
  mfaSecretEncrypted: string | null;
  publicKeyJwk: string | null;
  wrappedPrivateKey: string | null;
  keySaltBase64: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface SessionRecord {
  id: string;
  userId: string;
  tokenHash: string;
  mfaVerified: boolean;
  ipAddress: string;
  userAgent: string;
  lastActiveAt: string;
  expiresAt: string;
  revokedAt: string | null;
}

export interface VaultAssetRecord {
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
  status: AssetStatus;
  coverImageUrl: string;
  encryptedStorageKey: string;
  originalFileName: string;
  mimeType: string;
  fileSizeBytes: number;
  ivBase64: string;
  sha256Checksum: string;
  wrappedDekCreator: string;
  escrowedDekEnvelope: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AccessGrantRecord {
  id: string;
  assetId: string;
  userId: string;
  grantedVia: PaymentProvider;
  downloadCount: number;
  maxDownloads: number;
  expiresAt: string | null;
  createdAt: string;
}

export interface OrderRecord {
  id: string;
  buyerId: string;
  assetId: string;
  provider: PaymentProvider;
  providerOrderId: string;
  providerPaymentId: string | null;
  amountCents: number;
  platformFeeCents: number;
  currency: string;
  status: OrderStatus;
  createdAt: string;
  updatedAt: string;
}

export interface AuditLogRecord {
  id: string;
  actorId: string | null;
  actorEmail: string | null;
  actorRole: Role | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  ipAddress: string;
  userAgent: string;
  metadata?: Record<string, unknown>;
  createdAt: string;
}

export interface AnalyticsEventRecord {
  id: string;
  assetId: string | null;
  creatorId: string | null;
  userId: string | null;
  eventType: AnalyticsEventType;
  revenueCents: number;
  metadata?: Record<string, unknown>;
  createdAt: string;
}

export interface NotificationRecord {
  id: string;
  userId: string;
  title: string;
  message: string;
  type: NotificationType;
  read: boolean;
  actionUrl: string | null;
  createdAt: string;
}

interface StoreData {
  users: UserRecord[];
  sessions: SessionRecord[];
  assets: VaultAssetRecord[];
  accessGrants: AccessGrantRecord[];
  orders: OrderRecord[];
  auditLogs: AuditLogRecord[];
  analyticsEvents: AnalyticsEventRecord[];
  notifications: NotificationRecord[];
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
export const BLOBS_DIR = path.resolve(DATA_DIR, 'vault-blobs');
const STORE_PATH = path.resolve(DATA_DIR, 'vault-store.json');

function ensureDirectories() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.mkdirSync(BLOBS_DIR, { recursive: true });
}

export function resolveSafeBlobPath(objectKey: string): string {
  // Strictly allow vault/<id>/<uuid>.enc
  if (!/^vault\/[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-]+\.enc$/.test(objectKey)) {
    throw new Error('Invalid encrypted object key format.');
  }
  const normalizedName = objectKey.replace(/\//g, '__');
  const resolved = path.resolve(BLOBS_DIR, normalizedName);
  if (!resolved.startsWith(BLOBS_DIR + path.sep)) {
    throw new Error('Path traversal rejected.');
  }
  return resolved;
}

function createRealEncryptedSampleAsset(params: {
  id: string;
  creatorId: string;
  creatorName: string;
  title: string;
  slug: string;
  description: string;
  category: VaultAssetRecord['category'];
  tags: string[];
  priceCents: number;
  isFree: boolean;
  isHipaaPhi: boolean;
  coverImageUrl: string;
  dossierContent: string;
  originalFileName: string;
  createdAt: string;
}): VaultAssetRecord {
  const plaintext = Buffer.from(params.dossierContent, 'utf8');
  const sha256Checksum = sha256Hex(plaintext);
  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);

  const encryptedStorageKey = `vault/${params.creatorId}/${params.id}.enc`;
  const blobPath = resolveSafeBlobPath(encryptedStorageKey);
  fs.writeFileSync(blobPath, ciphertext);

  return {
    id: params.id,
    creatorId: params.creatorId,
    creatorName: params.creatorName,
    title: params.title,
    slug: params.slug,
    description: params.description,
    category: params.category,
    tags: params.tags,
    priceCents: params.priceCents,
    currency: 'USD',
    isFree: params.isFree,
    isHipaaPhi: params.isHipaaPhi,
    status: 'PUBLISHED',
    coverImageUrl: params.coverImageUrl,
    encryptedStorageKey,
    originalFileName: params.originalFileName,
    mimeType: 'text/plain; charset=utf-8',
    fileSizeBytes: plaintext.byteLength,
    ivBase64: iv.toString('base64'),
    sha256Checksum,
    wrappedDekCreator: sha256Hex(dek),
    escrowedDekEnvelope: encryptServerEnvelope(dek.toString('base64')),
    createdAt: params.createdAt,
    updatedAt: params.createdAt,
  };
}

function buildSeedStore(): StoreData {
  ensureDirectories();
  const now = new Date().toISOString();

  const curatorA = 'curator_maison_dumont';
  const curatorB = 'curator_aeon_clinic';
  const curatorC = 'curator_atelier_noir';

  const sampleAssets: VaultAssetRecord[] = [
    createRealEncryptedSampleAsset({
      id: 'asset_editorial_01',
      creatorId: curatorA,
      creatorName: 'Maison Isabelle Dumont',
      title: 'Autumn Archival Monograph & Lighting Notes',
      slug: 'autumn-archival-monograph',
      description:
        'A private haute-couture production monograph detailing medium-format silver gelatin lighting diagrams, textile sourcing ledgers from Como, and unreleased runway plates.',
      category: 'Editorial',
      tags: ['Monograph', 'Paris', 'Medium Format'],
      priceCents: 0,
      isFree: true,
      isHipaaPhi: false,
      coverImageUrl: '/src/assets/images/edition_editorial_dossier_1796192540591.jpg',
      originalFileName: 'maison-dumont-archival-monograph.txt',
      createdAt: now,
      dossierContent: [
        'VOGUEVAULT DECRYPTED ARCHIVAL MONOGRAPH',
        'Edition: Maison Isabelle Dumont — Autumn Monograph',
        'Classification: Complimentary Editorial Release',
        '------------------------------------------------------------',
        '01. Lighting Architecture: 35mm Leica M6, natural north skylight diffused through unbleached linen scrim.',
        '02. Textile Provenance: 180gsm double-faced silk crepe, Loom House #4, Como.',
        '03. Cryptographic Integrity: Decrypted locally inside your browser via Web Crypto AES-256-GCM.',
      ].join('\n'),
    }),
    createRealEncryptedSampleAsset({
      id: 'asset_wellness_02',
      creatorId: curatorB,
      creatorName: 'Aeon Longevity Geneva',
      title: 'Cellular NAD+ & Biomarker Reference Protocol',
      slug: 'cellular-nad-biomarker-protocol',
      description:
        'HIPAA-protected clinical longevity dossier covering quarterly lipid-panel interpretation, NAD+ titration schedules, and sleep-architecture recovery benchmarks for concierge patients.',
      category: 'Wellness',
      tags: ['Longevity', 'HIPAA PHI', 'Biomarkers'],
      priceCents: 18500,
      isFree: false,
      isHipaaPhi: true,
      coverImageUrl: '/src/assets/images/edition_longevity_protocol_1796192540304.jpg',
      originalFileName: 'aeon-cellular-longevity-protocol.txt',
      createdAt: now,
      dossierContent: [
        'VOGUEVAULT HIPAA-PROTECTED CLINICAL DOSSIER',
        'Issuing Practice: Aeon Longevity Geneva',
        'Classification: HIPAA PHI Encrypted Edition',
        '------------------------------------------------------------',
        '01. Baseline Biomarker Panel: ApoB < 60 mg/dL, hs-CRP < 0.5 mg/L, fasting insulin < 4.0 uIU/mL.',
        '02. NAD+ Precursor Titration: 12-week cyclical protocol paired with morning circadian lux exposure.',
        '03. Zero-Trust Custody: Ciphertext stored exclusively with AES-256-GCM and audited access trail.',
      ].join('\n'),
    }),
    createRealEncryptedSampleAsset({
      id: 'asset_masterclass_03',
      creatorId: curatorC,
      creatorName: 'Atelier Noir Studio',
      title: 'Couture Pattern Drafting & Leica Lookbook',
      slug: 'couture-pattern-drafting-lookbook',
      description:
        'Private studio masterclass notes and pleated silk draping specifications recorded during the Paris Autumn atelier sessions, paired with raw analog color-grading tables.',
      category: 'Masterclass',
      tags: ['Atelier', 'Couture', 'Masterclass'],
      priceCents: 12000,
      isFree: false,
      isHipaaPhi: false,
      coverImageUrl: '/src/assets/images/edition_atelier_masterclass_1796192542496.jpg',
      originalFileName: 'atelier-noir-couture-masterclass.txt',
      createdAt: now,
      dossierContent: [
        'VOGUEVAULT PRIVATE MASTERCLASS EDITION',
        'Atelier Noir Studio — Paris FW24 Technical Notes',
        '------------------------------------------------------------',
        '01. Bias Pleating Geometry: 14-degree grain offset with hand-basted horsehair hem reinforcement.',
        '02. Analog Print Calibration: Tri-X 400 pushed +1 stop in warm D-76 developer.',
        '03. Licensing Terms: Single private collector decryption key.',
      ].join('\n'),
    }),
    createRealEncryptedSampleAsset({
      id: 'asset_archive_04',
      creatorId: curatorB,
      creatorName: 'Aeon Longevity Geneva',
      title: 'Private Executive Health & Recovery Ledger',
      slug: 'executive-health-recovery-ledger',
      description:
        'End-to-end encrypted travel-recovery and circadian reset dossier crafted for executive clients crossing transcontinental time zones with minimal HRV suppression.',
      category: 'Archive',
      tags: ['Executive Health', 'Circadian', 'HIPAA PHI'],
      priceCents: 24000,
      isFree: false,
      isHipaaPhi: true,
      coverImageUrl: '/src/assets/images/edition_bespoke_archive_1796192541131.jpg',
      originalFileName: 'executive-recovery-ledger.txt',
      createdAt: now,
      dossierContent: [
        'VOGUEVAULT PRIVATE EXECUTIVE RECOVERY LEDGER',
        'Classification: HIPAA PHI — Encrypted Archive',
        '------------------------------------------------------------',
        '01. Eastbound Phase Advance: 48-hour melatonin micro-dosing (0.3mg) + 10,000 lux dawn anchor.',
        '02. Hydration & Electrolyte Matrix: 600mg sodium / 250mg potassium per 500mL pressurized cabin hour.',
        '03. Cryptographic Audit: Access logged under §164.312(b) audit controls.',
      ].join('\n'),
    }),
  ];

  return {
    users: [],
    sessions: [],
    assets: sampleAssets,
    accessGrants: [],
    orders: [],
    auditLogs: [
      {
        id: 'audit_init_01',
        actorId: null,
        actorEmail: 'system@voguevault.internal',
        actorRole: null,
        action: 'VAULT_INITIALIZED',
        resourceType: 'VaultStorage',
        resourceId: null,
        ipAddress: '127.0.0.1',
        userAgent: 'VogueVault-Bootstrap',
        metadata: { encryptedEditions: sampleAssets.length },
        createdAt: now,
      },
    ],
    analyticsEvents: [],
    notifications: [],
  };
}

class VaultStore {
  private data: StoreData;

  constructor() {
    ensureDirectories();
    if (fs.existsSync(STORE_PATH)) {
      try {
        const raw = fs.readFileSync(STORE_PATH, 'utf8');
        this.data = JSON.parse(raw) as StoreData;
        this.rehydrateSampleEnvelopesIfNeeded();
      } catch {
        this.data = buildSeedStore();
        this.persist();
      }
    } else {
      this.data = buildSeedStore();
      this.persist();
    }
  }

  private rehydrateSampleEnvelopesIfNeeded() {
    // Seeded sample assets use an ephemeral key when VAULT_MASTER_KEY_HEX is not set;
    // re-encrypt sample dossiers if their ciphertext blobs are missing or key rotated.
    const sampleIds = new Set([
      'asset_editorial_01',
      'asset_wellness_02',
      'asset_masterclass_03',
      'asset_archive_04',
    ]);
    const hasMissingBlob = this.data.assets.some((a) => {
      if (!sampleIds.has(a.id)) return false;
      try {
        return !fs.existsSync(resolveSafeBlobPath(a.encryptedStorageKey));
      } catch {
        return true;
      }
    });
    if (hasMissingBlob || !process.env.VAULT_MASTER_KEY_HEX) {
      const fresh = buildSeedStore();
      const freshById = new Map(fresh.assets.map((a) => [a.id, a]));
      this.data.assets = this.data.assets.map((existing) => freshById.get(existing.id) ?? existing);
      for (const seeded of fresh.assets) {
        if (!this.data.assets.some((a) => a.id === seeded.id)) {
          this.data.assets.push(seeded);
        }
      }
      this.persist();
    }
  }

  persist() {
    ensureDirectories();
    const tmp = `${STORE_PATH}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2), 'utf8');
    fs.renameSync(tmp, STORE_PATH);
  }

  get state(): StoreData {
    return this.data;
  }

  hasAdminUser(): boolean {
    return this.data.users.some((u) => u.role === 'ADMIN');
  }

  findUserByEmail(email: string): UserRecord | undefined {
    const clean = email.trim().toLowerCase();
    return this.data.users.find((u) => u.email === clean);
  }

  findUserById(id: string): UserRecord | undefined {
    return this.data.users.find((u) => u.id === id);
  }

  recordAudit(params: {
    actorId?: string | null;
    actorEmail?: string | null;
    actorRole?: Role | null;
    action: string;
    resourceType: string;
    resourceId?: string | null;
    ipAddress: string;
    userAgent: string;
    metadata?: Record<string, unknown>;
  }) {
    this.data.auditLogs.unshift({
      id: `aud_${crypto.randomUUID()}`,
      actorId: params.actorId ?? null,
      actorEmail: params.actorEmail ?? null,
      actorRole: params.actorRole ?? null,
      action: params.action,
      resourceType: params.resourceType,
      resourceId: params.resourceId ?? null,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: params.metadata,
      createdAt: new Date().toISOString(),
    });
    if (this.data.auditLogs.length > 500) {
      this.data.auditLogs.length = 500;
    }
    this.persist();
  }

  addNotification(params: {
    userId: string;
    title: string;
    message: string;
    type: NotificationType;
    actionUrl?: string | null;
  }) {
    this.data.notifications.unshift({
      id: `notif_${crypto.randomUUID()}`,
      userId: params.userId,
      title: params.title,
      message: params.message,
      type: params.type,
      read: false,
      actionUrl: params.actionUrl ?? null,
      createdAt: new Date().toISOString(),
    });
    this.persist();
  }

  recordAnalytics(params: {
    assetId?: string | null;
    creatorId?: string | null;
    userId?: string | null;
    eventType: AnalyticsEventType;
    revenueCents?: number;
    metadata?: Record<string, unknown>;
  }) {
    this.data.analyticsEvents.push({
      id: `evt_${crypto.randomUUID()}`,
      assetId: params.assetId ?? null,
      creatorId: params.creatorId ?? null,
      userId: params.userId ?? null,
      eventType: params.eventType,
      revenueCents: params.revenueCents ?? 0,
      metadata: params.metadata,
      createdAt: new Date().toISOString(),
    });
    this.persist();
  }
}

export const vaultStore = new VaultStore();
