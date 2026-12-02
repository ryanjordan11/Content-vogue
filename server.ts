import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import bcrypt from 'bcryptjs';
import QRCode from 'qrcode';
import Stripe from 'stripe';
import { z } from 'zod';
import { createServer as createViteServer } from 'vite';
import {
  buildOtpAuthUri,
  createHipaaS3PresignedUrl,
  createLocalStorageToken,
  decryptServerEnvelope,
  encryptServerEnvelope,
  generateTotpSecret,
  isHipaaS3Configured,
  sha256Hex,
  verifyLocalStorageToken,
  verifyTotp,
} from './server/vault-crypto';
import {
  resolveSafeBlobPath,
  vaultStore,
  type PaymentProvider,
  type VaultAssetRecord,
} from './server/vault-store';
import {
  createAuthSession,
  getClientMeta,
  requireAuth,
  verifyBearerSession,
  type AuthedRequest,
} from './server/auth';

const PORT = 3000;

// In-memory sliding-window rate limiter
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
function checkRateLimit(key: string, limit = 20, windowMs = 60_000): boolean {
  const now = Date.now();
  const existing = rateBuckets.get(key);
  if (!existing || existing.resetAt < now) {
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (existing.count >= limit) return false;
  existing.count += 1;
  return true;
}

function getStripeClient(): Stripe | null {
  const key = process.env.STRIPE_SECRET_KEY;
  if (!key) return null;
  return new Stripe(key, { typescript: true });
}

function isPayPalConfigured(): boolean {
  return Boolean(process.env.PAYPAL_CLIENT_ID && process.env.PAYPAL_CLIENT_SECRET);
}

function getPayPalBaseUrl(): string {
  return process.env.PAYPAL_ENV === 'production'
    ? 'https://api-m.paypal.com'
    : 'https://api-m.sandbox.paypal.com';
}

async function getPayPalAccessToken(): Promise<string> {
  const clientId = process.env.PAYPAL_CLIENT_ID!;
  const secret = process.env.PAYPAL_CLIENT_SECRET!;
  const creds = Buffer.from(`${clientId}:${secret}`).toString('base64');
  const res = await fetch(`${getPayPalBaseUrl()}/v1/oauth2/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${creds}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: 'grant_type=client_credentials',
  });
  if (!res.ok) throw new Error('PayPal authentication failed.');
  const json = (await res.json()) as { access_token: string };
  return json.access_token;
}

function fulfillOrderIdempotently(params: {
  providerOrderId: string;
  providerPaymentId: string;
  provider: PaymentProvider;
  ipAddress: string;
  userAgent: string;
}) {
  const order = vaultStore.state.orders.find((o) => o.providerOrderId === params.providerOrderId);
  if (!order) throw new Error(`Order not found for ${params.providerOrderId}`);
  if (order.status === 'COMPLETED') return order;

  const asset = vaultStore.state.assets.find((a) => a.id === order.assetId);
  if (!asset) throw new Error('Referenced vault asset not found.');

  order.status = 'COMPLETED';
  order.providerPaymentId = params.providerPaymentId;
  order.updatedAt = new Date().toISOString();

  const existingGrant = vaultStore.state.accessGrants.find(
    (g) => g.assetId === order.assetId && g.userId === order.buyerId
  );
  if (existingGrant) {
    existingGrant.grantedVia = params.provider;
    existingGrant.maxDownloads = Math.max(existingGrant.maxDownloads, 15);
  } else {
    vaultStore.state.accessGrants.push({
      id: `gr_${crypto.randomUUID()}`,
      assetId: order.assetId,
      userId: order.buyerId,
      grantedVia: params.provider,
      downloadCount: 0,
      maxDownloads: 15,
      expiresAt: null,
      createdAt: new Date().toISOString(),
    });
  }

  vaultStore.recordAnalytics({
    assetId: order.assetId,
    creatorId: asset.creatorId,
    userId: order.buyerId,
    eventType: 'PURCHASE',
    revenueCents: order.amountCents,
    metadata: { provider: params.provider },
  });

  vaultStore.addNotification({
    userId: order.buyerId,
    title: 'Vault Asset Unlocked',
    message: `Encrypted decryption key for "${asset.title}" is now available.`,
    type: 'PAYMENT',
    actionUrl: `/vault/${asset.slug}`,
  });

  if (vaultStore.findUserById(asset.creatorId)) {
    vaultStore.addNotification({
      userId: asset.creatorId,
      title: 'New Luxury Acquisition',
      message: `"${asset.title}" was acquired for $${(order.amountCents / 100).toFixed(2)}.`,
      type: 'PAYMENT',
      actionUrl: '/dashboard',
    });
  }

  const buyer = vaultStore.findUserById(order.buyerId);
  vaultStore.recordAudit({
    actorId: order.buyerId,
    actorEmail: buyer?.email ?? null,
    actorRole: buyer?.role ?? null,
    action: 'ORDER_FULFILLED',
    resourceType: 'VaultAsset',
    resourceId: order.assetId,
    ipAddress: params.ipAddress,
    userAgent: params.userAgent,
    metadata: { orderId: order.id, provider: params.provider, amountCents: order.amountCents },
  });

  vaultStore.persist();
  return order;
}

function sanitizeAssetForListing(asset: VaultAssetRecord) {
  return {
    id: asset.id,
    creatorId: asset.creatorId,
    creatorName: asset.creatorName,
    title: asset.title,
    slug: asset.slug,
    description: asset.description,
    category: asset.category,
    tags: asset.tags,
    priceCents: asset.priceCents,
    currency: asset.currency,
    isFree: asset.isFree,
    isHipaaPhi: asset.isHipaaPhi,
    status: asset.status,
    coverImageUrl: asset.coverImageUrl,
    originalFileName: asset.originalFileName,
    mimeType: asset.mimeType,
    fileSizeBytes: asset.fileSizeBytes,
    sha256Checksum: asset.sha256Checksum,
    createdAt: asset.createdAt,
  };
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Security headers (iframe-compatible: no X-Frame-Options: DENY)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  // 1. Raw body endpoints (Stripe Webhook & Local Encrypted Blob PUT) MUST precede express.json()
  app.post(
    '/api/payments/stripe/webhook',
    express.raw({ type: 'application/json' }),
    (req, res) => {
      const stripe = getStripeClient();
      const sig = req.headers['stripe-signature'];
      const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
      if (!stripe || !webhookSecret || typeof sig !== 'string') {
        res.status(400).json({ error: 'Stripe webhook not configured or missing signature.' });
        return;
      }
      try {
        const event = stripe.webhooks.constructEvent(req.body as Buffer, sig, webhookSecret);
        if (event.type === 'checkout.session.completed') {
          const cs = event.data.object;
          const { ipAddress, userAgent } = getClientMeta(req);
          fulfillOrderIdempotently({
            providerOrderId: cs.id,
            providerPaymentId: String(cs.payment_intent ?? cs.id),
            provider: 'STRIPE',
            ipAddress,
            userAgent,
          });
        }
        res.json({ received: true });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Webhook verification failed.',
        });
      }
    }
  );

  app.put(
    '/api/storage/signed/:token',
    express.raw({ type: '*/*', limit: '50mb' }),
    (req, res) => {
      const token = req.params.token;
      const verified = verifyLocalStorageToken(token, 'PUT');
      if (!verified) {
        res.status(403).json({ error: 'Signed upload token expired or invalid.' });
        return;
      }
      try {
        const safePath = resolveSafeBlobPath(verified.objectKey);
        const buf = Buffer.isBuffer(req.body) ? req.body : Buffer.from(req.body ?? '');
        if (buf.byteLength === 0) {
          res.status(400).json({ error: 'Empty encrypted payload rejected.' });
          return;
        }
        fs.writeFileSync(safePath, buf);
        res.status(200).json({ ok: true, bytesWritten: buf.byteLength });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Unable to store encrypted object.',
        });
      }
    }
  );

  app.get('/api/storage/signed/:token', (req, res) => {
    const token = req.params.token;
    const verified = verifyLocalStorageToken(token, 'GET');
    if (!verified) {
      res.status(403).json({ error: 'Signed download token expired or invalid.' });
      return;
    }
    try {
      const safePath = resolveSafeBlobPath(verified.objectKey);
      if (!fs.existsSync(safePath)) {
        res.status(404).json({ error: 'Encrypted vault blob not found.' });
        return;
      }
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Cache-Control', 'no-store');
      fs.createReadStream(safePath).pipe(res);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid object key.' });
    }
  });

  app.use(express.json({ limit: '2mb' }));

  // --- Capabilities (no secrets exposed) ---
  app.get('/api/config/capabilities', (_req, res) => {
    const adminPasscodeConfigured = Boolean(process.env.ADMIN_PASSCODE?.trim());
    res.json({
      stripeConfigured: Boolean(process.env.STRIPE_SECRET_KEY),
      paypalConfigured: isPayPalConfigured(),
      s3Configured: isHipaaS3Configured(),
      adminPasscodeConfigured,
      adminClaimAvailable: !adminPasscodeConfigured && !vaultStore.hasAdminUser(),
    });
  });

  // --- Auth Routes ---
  const registerSchema = z.object({
    email: z.string().email(),
    name: z.string().trim().min(2).max(80),
    password: z.string().min(12).max(128),
    role: z.enum(['CLIENT', 'CREATOR']).default('CLIENT'),
    publicKeyJwk: z.string().optional(),
    wrappedPrivateKey: z.string().optional(),
    keySaltBase64: z.string().optional(),
  });

  app.post('/api/auth/register', async (req, res) => {
    const { ipAddress, userAgent } = getClientMeta(req);
    if (!checkRateLimit(`reg:${ipAddress}`, 12, 60_000)) {
      res.status(429).json({ error: 'Too many registration attempts. Please wait a minute.' });
      return;
    }

    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Passphrase must be at least 12 characters with valid details.' });
      return;
    }

    const cleanEmail = parsed.data.email.trim().toLowerCase();
    if (vaultStore.findUserByEmail(cleanEmail)) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const passwordHash = await bcrypt.hash(parsed.data.password, 12);
    const now = new Date().toISOString();
    const user = {
      id: `usr_${crypto.randomUUID()}`,
      email: cleanEmail,
      name: parsed.data.name,
      passwordHash,
      role: parsed.data.role,
      isSuspended: false,
      mfaEnabled: false,
      mfaSecretEncrypted: null,
      publicKeyJwk: parsed.data.publicKeyJwk ?? null,
      wrappedPrivateKey: parsed.data.wrappedPrivateKey ?? null,
      keySaltBase64: parsed.data.keySaltBase64 ?? null,
      createdAt: now,
      updatedAt: now,
    };

    vaultStore.state.users.push(user);
    vaultStore.persist();

    const { token } = await createAuthSession(req, user, false);
    vaultStore.recordAudit({
      actorId: user.id,
      actorEmail: user.email,
      actorRole: user.role,
      action: 'USER_REGISTERED',
      resourceType: 'User',
      resourceId: user.id,
      ipAddress,
      userAgent,
    });

    vaultStore.addNotification({
      userId: user.id,
      title: 'Keypair & Vault Provisioned',
      message:
        user.role === 'CREATOR'
          ? 'Enroll TOTP MFA in Security Settings to unlock Creator Atelier uploads.'
          : 'Your private RSA-OAEP keypair is active for encrypted vault acquisitions.',
      type: 'SECURITY',
      actionUrl: user.role === 'CREATOR' ? '/settings/security' : '/vault',
    });

    res.status(201).json({
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        mfaEnabled: user.mfaEnabled,
        publicKeyJwk: user.publicKeyJwk,
      },
    });
  });

  const loginSchema = z.object({
    email: z.string().email(),
    password: z.string().min(1),
    totpCode: z.string().optional(),
  });

  app.post('/api/auth/login', async (req, res) => {
    const { ipAddress, userAgent } = getClientMeta(req);
    if (!checkRateLimit(`login:${ipAddress}`, 15, 60_000)) {
      res.status(429).json({ error: 'Too many sign-in attempts. Please wait a minute.' });
      return;
    }

    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid credentials format.' });
      return;
    }

    const cleanEmail = parsed.data.email.trim().toLowerCase();
    const user = vaultStore.findUserByEmail(cleanEmail);
    if (!user || !(await bcrypt.compare(parsed.data.password, user.passwordHash))) {
      vaultStore.recordAudit({
        action: 'LOGIN_FAILED',
        resourceType: 'User',
        ipAddress,
        userAgent,
        metadata: { email: cleanEmail },
      });
      res.status(401).json({ error: 'Invalid email or passphrase.' });
      return;
    }

    if (user.isSuspended) {
      res.status(403).json({ error: 'Account suspended by Governance administrator.' });
      return;
    }

    let mfaVerified = false;
    if (user.mfaEnabled && user.mfaSecretEncrypted) {
      if (!parsed.data.totpCode) {
        res.status(200).json({ mfaRequired: true });
        return;
      }
      try {
        const secret = decryptServerEnvelope(user.mfaSecretEncrypted);
        if (!verifyTotp(secret, parsed.data.totpCode)) {
          vaultStore.recordAudit({
            actorId: user.id,
            actorEmail: user.email,
            actorRole: user.role,
            action: 'MFA_FAILED',
            resourceType: 'User',
            resourceId: user.id,
            ipAddress,
            userAgent,
          });
          res.status(401).json({ error: 'Invalid 6-digit MFA authenticator code.' });
          return;
        }
        mfaVerified = true;
      } catch {
        res.status(400).json({
          error:
            'Stored MFA secret could not be unlocked after key rotation. Please re-register or configure VAULT_MASTER_KEY_HEX.',
        });
        return;
      }
    }

    const { token } = await createAuthSession(req, user, mfaVerified);
    vaultStore.recordAudit({
      actorId: user.id,
      actorEmail: user.email,
      actorRole: user.role,
      action: 'LOGIN_SUCCESS',
      resourceType: 'User',
      resourceId: user.id,
      ipAddress,
      userAgent,
    });

    res.json({
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        mfaEnabled: user.mfaEnabled,
        publicKeyJwk: user.publicKeyJwk,
      },
    });
  });

  app.post('/api/auth/logout', async (req: AuthedRequest, res) => {
    const ctx = await verifyBearerSession(req);
    if (ctx) {
      const { ipAddress, userAgent } = getClientMeta(req);
      ctx.session.revokedAt = new Date().toISOString();
      vaultStore.persist();
      vaultStore.recordAudit({
        actorId: ctx.user.id,
        actorEmail: ctx.user.email,
        actorRole: ctx.user.role,
        action: 'LOGOUT',
        resourceType: 'Session',
        resourceId: ctx.session.id,
        ipAddress,
        userAgent,
      });
    }
    res.json({ ok: true });
  });

  app.get('/api/auth/me', async (req, res) => {
    const ctx = await verifyBearerSession(req);
    if (!ctx) {
      res.json({ user: null });
      return;
    }
    const { id, email, name, role, mfaEnabled, publicKeyJwk } = ctx.user;
    const unlockedAssetIds = vaultStore.state.accessGrants
      .filter((g) => g.userId === id)
      .map((g) => g.assetId);
    res.json({
      user: {
        id,
        email,
        name,
        role,
        mfaEnabled,
        mfaVerified: ctx.session.mfaVerified,
        publicKeyJwk,
        unlockedAssetIds,
      },
    });
  });

  app.post('/api/auth/mfa/setup', requireAuth(), async (req: AuthedRequest, res) => {
    const { user } = req.auth!;
    const secret = generateTotpSecret();
    const otpauthUri = buildOtpAuthUri(user.email, secret);
    const qrDataUrl = await QRCode.toDataURL(otpauthUri);

    user.mfaSecretEncrypted = encryptServerEnvelope(secret);
    user.mfaEnabled = false;
    user.updatedAt = new Date().toISOString();
    vaultStore.persist();

    res.json({ qrDataUrl, manualSecret: secret });
  });

  app.post('/api/auth/mfa/verify', requireAuth(), (req: AuthedRequest, res) => {
    const parsed = z.object({ code: z.string().regex(/^\d{6}$/) }).safeParse(req.body);
    const { user, session } = req.auth!;
    if (!parsed.success || !user.mfaSecretEncrypted) {
      res.status(400).json({ error: 'Invalid MFA verification code or setup state.' });
      return;
    }

    const secret = decryptServerEnvelope(user.mfaSecretEncrypted);
    if (!verifyTotp(secret, parsed.data.code)) {
      res.status(400).json({ error: 'Authenticator code did not match. Check device clock.' });
      return;
    }

    user.mfaEnabled = true;
    user.updatedAt = new Date().toISOString();
    session.mfaVerified = true;
    vaultStore.persist();

    const { ipAddress, userAgent } = getClientMeta(req);
    vaultStore.addNotification({
      userId: user.id,
      title: 'HIPAA TOTP MFA Activated',
      message: 'Authenticator multi-factor protection is now active on your account.',
      type: 'SECURITY',
    });

    vaultStore.recordAudit({
      actorId: user.id,
      actorEmail: user.email,
      actorRole: user.role,
      action: 'MFA_ENABLED',
      resourceType: 'User',
      resourceId: user.id,
      ipAddress,
      userAgent,
    });

    res.json({ mfaEnabled: true });
  });

  // --- First-Run Admin Claim / Configured ADMIN_PASSCODE Bootstrap ---
  const bootstrapSchema = z.object({
    email: z.string().email(),
    name: z.string().trim().min(2).max(80),
    password: z.string().min(12).max(128),
    passcode: z.string().optional(),
    publicKeyJwk: z.string().optional(),
    wrappedPrivateKey: z.string().optional(),
    keySaltBase64: z.string().optional(),
  });

  app.post('/api/admin/bootstrap', async (req, res) => {
    const { ipAddress, userAgent } = getClientMeta(req);
    if (!checkRateLimit(`admin_boot:${ipAddress}`, 8, 60_000)) {
      res.status(429).json({ error: 'Too many bootstrap attempts.' });
      return;
    }

    const parsed = bootstrapSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Valid name, email, and 12+ character passphrase required.' });
      return;
    }

    const envPasscode = process.env.ADMIN_PASSCODE?.trim();
    if (envPasscode) {
      const provided = parsed.data.passcode ?? '';
      const a = crypto.createHash('sha256').update(envPasscode).digest();
      const b = crypto.createHash('sha256').update(provided).digest();
      if (!crypto.timingSafeEqual(a, b)) {
        vaultStore.recordAudit({
          action: 'ADMIN_BOOTSTRAP_DENIED',
          resourceType: 'User',
          ipAddress,
          userAgent,
        });
        res.status(403).json({ error: 'Invalid server ADMIN_PASSCODE.' });
        return;
      }
    } else if (vaultStore.hasAdminUser()) {
      res.status(403).json({
        error: 'Administrator account already claimed. Sign in via standard Private Access.',
      });
      return;
    }

    const cleanEmail = parsed.data.email.trim().toLowerCase();
    const existing = vaultStore.findUserByEmail(cleanEmail);
    const now = new Date().toISOString();
    let adminUser = existing;

    if (adminUser) {
      adminUser.role = 'ADMIN';
      adminUser.passwordHash = await bcrypt.hash(parsed.data.password, 12);
      adminUser.updatedAt = now;
    } else {
      adminUser = {
        id: `usr_${crypto.randomUUID()}`,
        email: cleanEmail,
        name: parsed.data.name,
        passwordHash: await bcrypt.hash(parsed.data.password, 12),
        role: 'ADMIN',
        isSuspended: false,
        mfaEnabled: false,
        mfaSecretEncrypted: null,
        publicKeyJwk: parsed.data.publicKeyJwk ?? null,
        wrappedPrivateKey: parsed.data.wrappedPrivateKey ?? null,
        keySaltBase64: parsed.data.keySaltBase64 ?? null,
        createdAt: now,
        updatedAt: now,
      };
      vaultStore.state.users.push(adminUser);
    }

    vaultStore.persist();
    const { token } = await createAuthSession(req, adminUser, false);
    vaultStore.recordAudit({
      actorId: adminUser.id,
      actorEmail: adminUser.email,
      actorRole: adminUser.role,
      action: 'ADMIN_CLAIMED',
      resourceType: 'User',
      resourceId: adminUser.id,
      ipAddress,
      userAgent,
    });

    res.status(201).json({
      token,
      user: {
        id: adminUser.id,
        email: adminUser.email,
        name: adminUser.name,
        role: adminUser.role,
        mfaEnabled: adminUser.mfaEnabled,
        publicKeyJwk: adminUser.publicKeyJwk,
      },
    });
  });

  // --- Vault Assets & Search ---
  app.get('/api/assets', (_req, res) => {
    const assets = vaultStore.state.assets
      .filter((a) => a.status === 'PUBLISHED')
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map(sanitizeAssetForListing);
    res.json({ assets });
  });

  app.get('/api/assets/:slug', async (req, res) => {
    const asset = vaultStore.state.assets.find(
      (a) => a.slug === req.params.slug && a.status === 'PUBLISHED'
    );
    if (!asset) {
      res.status(404).json({ error: 'Vault edition not found.' });
      return;
    }

    const ctx = await verifyBearerSession(req);
    const hasGrant = ctx
      ? asset.isFree ||
        asset.creatorId === ctx.user.id ||
        ctx.user.role === 'ADMIN' ||
        vaultStore.state.accessGrants.some(
          (g) => g.assetId === asset.id && g.userId === ctx.user.id
        )
      : false;

    vaultStore.recordAnalytics({
      assetId: asset.id,
      creatorId: asset.creatorId,
      userId: ctx?.user.id ?? null,
      eventType: 'VIEW',
    });

    res.json({ asset: sanitizeAssetForListing(asset), hasGrant });
  });

  app.get('/api/search', (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const category = typeof req.query.category === 'string' ? req.query.category.trim() : 'ALL';
    const tier = typeof req.query.tier === 'string' ? req.query.tier : 'all';
    const hipaaOnly = req.query.hipaa === 'true';

    const tokens = q ? q.split(/\s+/).filter(Boolean) : [];

    const scored = vaultStore.state.assets
      .filter((a) => a.status === 'PUBLISHED')
      .filter((a) => (category && category !== 'ALL' ? a.category === category : true))
      .filter((a) => (tier === 'free' ? a.isFree : tier === 'paid' ? !a.isFree : true))
      .filter((a) => (hipaaOnly ? a.isHipaaPhi : true))
      .map((a) => {
        if (tokens.length === 0) return { asset: a, rank: 1 };
        let rank = 0;
        const titleL = a.title.toLowerCase();
        const catL = a.category.toLowerCase();
        const descL = a.description.toLowerCase();
        const creatorL = a.creatorName.toLowerCase();
        const tagsL = a.tags.join(' ').toLowerCase();

        for (const tok of tokens) {
          if (titleL.includes(tok)) rank += 4;
          if (catL.includes(tok) || tagsL.includes(tok)) rank += 2.5;
          if (creatorL.includes(tok)) rank += 2;
          if (descL.includes(tok)) rank += 1;
        }
        return { asset: a, rank };
      })
      .filter((item) => item.rank > 0)
      .sort((a, b) => b.rank - a.rank || b.asset.createdAt.localeCompare(a.asset.createdAt))
      .slice(0, 30)
      .map((item) => ({ ...sanitizeAssetForListing(item.asset), rank: item.rank }));

    res.json({ results: scored });
  });

  app.post(
    '/api/assets/upload-url',
    requireAuth({ roles: ['CREATOR', 'ADMIN'], requireMfa: true }),
    (req: AuthedRequest, res) => {
      const parsed = z
        .object({
          fileSizeBytes: z.number().int().positive().max(48 * 1024 * 1024),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid encrypted payload size (max 48 MB).' });
        return;
      }

      const { user } = req.auth!;
      const encryptedStorageKey = `vault/${user.id}/${crypto.randomUUID()}.enc`;

      if (isHipaaS3Configured()) {
        const presigned = createHipaaS3PresignedUrl({
          method: 'PUT',
          objectKey: encryptedStorageKey,
          expiresInSeconds: 120,
        });
        res.json({
          encryptedStorageKey,
          uploadUrl: presigned.url,
          requiredHeaders: presigned.requiredHeaders,
        });
        return;
      }

      const token = createLocalStorageToken({
        method: 'PUT',
        objectKey: encryptedStorageKey,
        expiresInSeconds: 120,
      });
      res.json({
        encryptedStorageKey,
        uploadUrl: `/api/storage/signed/${token}`,
        requiredHeaders: { 'Content-Type': 'application/octet-stream' },
      });
    }
  );

  const createAssetSchema = z.object({
    title: z.string().trim().min(3).max(120),
    description: z.string().trim().min(10).max(4000),
    category: z.enum(['Editorial', 'Wellness', 'Masterclass', 'Archive']),
    tags: z.array(z.string().trim().max(32)).max(8).default([]),
    priceCents: z.number().int().min(0).max(5_000_000),
    isFree: z.boolean().default(false),
    isHipaaPhi: z.boolean().default(false),
    encryptedStorageKey: z.string().min(10),
    originalFileName: z.string().trim().min(1).max(180),
    mimeType: z.string().trim().min(3).max(120),
    fileSizeBytes: z.number().int().positive(),
    ivBase64: z.string().min(8),
    sha256Checksum: z.string().regex(/^[0-9a-f]{64}$/i),
    wrappedDekCreator: z.string().min(16),
    rawDekBase64: z.string().min(16).optional(),
  });

  app.post(
    '/api/assets',
    requireAuth({ roles: ['CREATOR', 'ADMIN'], requireMfa: true }),
    (req: AuthedRequest, res) => {
      const parsed = createAssetSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid encrypted vault asset metadata.' });
        return;
      }

      const { user } = req.auth!;
      const coverMap: Record<VaultAssetRecord['category'], string> = {
        Editorial: '/src/assets/images/edition_editorial_dossier_1796192540591.jpg',
        Wellness: '/src/assets/images/edition_longevity_protocol_1796192540304.jpg',
        Masterclass: '/src/assets/images/edition_atelier_masterclass_1796192542496.jpg',
        Archive: '/src/assets/images/edition_bespoke_archive_1796192541131.jpg',
      };

      const slugBase = parsed.data.title
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/(^-|-$)/g, '');
      const slug = `${slugBase}-${Date.now().toString(36)}`;
      const now = new Date().toISOString();

      const asset: VaultAssetRecord = {
        id: `ast_${crypto.randomUUID()}`,
        creatorId: user.id,
        creatorName: user.name,
        title: parsed.data.title,
        slug,
        description: parsed.data.description,
        category: parsed.data.category,
        tags: parsed.data.tags,
        priceCents: parsed.data.isFree ? 0 : parsed.data.priceCents,
        currency: 'USD',
        isFree: parsed.data.isFree,
        isHipaaPhi: parsed.data.isHipaaPhi,
        status: 'PUBLISHED',
        coverImageUrl: coverMap[parsed.data.category],
        encryptedStorageKey: parsed.data.encryptedStorageKey,
        originalFileName: parsed.data.originalFileName,
        mimeType: parsed.data.mimeType,
        fileSizeBytes: parsed.data.fileSizeBytes,
        ivBase64: parsed.data.ivBase64,
        sha256Checksum: parsed.data.sha256Checksum.toLowerCase(),
        wrappedDekCreator: parsed.data.wrappedDekCreator,
        escrowedDekEnvelope: parsed.data.rawDekBase64
          ? encryptServerEnvelope(parsed.data.rawDekBase64)
          : null,
        createdAt: now,
        updatedAt: now,
      };

      vaultStore.state.assets.unshift(asset);
      vaultStore.persist();

      const { ipAddress, userAgent } = getClientMeta(req);
      vaultStore.recordAudit({
        actorId: user.id,
        actorEmail: user.email,
        actorRole: user.role,
        action: 'ASSET_UPLOADED',
        resourceType: 'VaultAsset',
        resourceId: asset.id,
        ipAddress,
        userAgent,
        metadata: { isHipaaPhi: asset.isHipaaPhi, sha256Checksum: asset.sha256Checksum },
      });

      res.status(201).json({ asset: sanitizeAssetForListing(asset) });
    }
  );

  app.post('/api/assets/:id/download', requireAuth(), (req: AuthedRequest, res) => {
    const { user, session } = req.auth!;
    if ((user.role === 'CREATOR' || user.role === 'ADMIN' || user.mfaEnabled) && !session.mfaVerified) {
      if (user.mfaEnabled) {
        res.status(403).json({ error: 'Verify your 6-digit MFA session before decrypting assets.' });
        return;
      }
    }

    const asset = vaultStore.state.assets.find((a) => a.id === req.params.id);
    if (!asset) {
      res.status(404).json({ error: 'Vault edition not found.' });
      return;
    }

    const isCreatorOrAdmin = asset.creatorId === user.id || user.role === 'ADMIN';
    let grant = vaultStore.state.accessGrants.find(
      (g) => g.assetId === asset.id && g.userId === user.id
    );

    if (!grant && asset.isFree && !isCreatorOrAdmin) {
      grant = {
        id: `gr_${crypto.randomUUID()}`,
        assetId: asset.id,
        userId: user.id,
        grantedVia: 'FREE',
        downloadCount: 0,
        maxDownloads: 20,
        expiresAt: null,
        createdAt: new Date().toISOString(),
      };
      vaultStore.state.accessGrants.push(grant);
    }

    if (!isCreatorOrAdmin && !grant) {
      res.status(403).json({ error: 'Acquisition required before decrypting this edition.' });
      return;
    }

    if (grant) {
      if (grant.expiresAt && new Date(grant.expiresAt).getTime() < Date.now()) {
        res.status(403).json({ error: 'Access window expired.' });
        return;
      }
      if (grant.downloadCount >= grant.maxDownloads) {
        res.status(403).json({ error: 'Download license limit reached.' });
        return;
      }
      grant.downloadCount += 1;
    }

    const downloadUrl = isHipaaS3Configured()
      ? createHipaaS3PresignedUrl({
          method: 'GET',
          objectKey: asset.encryptedStorageKey,
          expiresInSeconds: 60,
        }).url
      : `/api/storage/signed/${createLocalStorageToken({
          method: 'GET',
          objectKey: asset.encryptedStorageKey,
          expiresInSeconds: 60,
        })}`;

    let rawDekBase64: string | null = null;
    if (asset.escrowedDekEnvelope) {
      rawDekBase64 = decryptServerEnvelope(asset.escrowedDekEnvelope);
    }

    vaultStore.recordAnalytics({
      assetId: asset.id,
      creatorId: asset.creatorId,
      userId: user.id,
      eventType: 'DOWNLOAD',
    });

    const { ipAddress, userAgent } = getClientMeta(req);
    vaultStore.recordAudit({
      actorId: user.id,
      actorEmail: user.email,
      actorRole: user.role,
      action: 'ASSET_DOWNLOADED',
      resourceType: 'VaultAsset',
      resourceId: asset.id,
      ipAddress,
      userAgent,
      metadata: { isHipaaPhi: asset.isHipaaPhi },
    });

    res.json({
      downloadUrl,
      ivBase64: asset.ivBase64,
      mimeType: asset.mimeType,
      originalFileName: asset.originalFileName,
      sha256Checksum: asset.sha256Checksum,
      rawDekBase64,
    });
  });

  // --- Dual Payment Rails (Stripe + PayPal + Sandbox Settlement) ---
  app.post('/api/payments/stripe/checkout', requireAuth(), async (req: AuthedRequest, res) => {
    const parsed = z.object({ assetId: z.string().min(3) }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid asset identifier.' });
      return;
    }

    const { user } = req.auth!;
    const asset = vaultStore.state.assets.find(
      (a) => a.id === parsed.data.assetId && a.status === 'PUBLISHED' && !a.isFree
    );
    if (!asset) {
      res.status(400).json({ error: 'Vault edition unavailable for paid checkout.' });
      return;
    }

    const stripe = getStripeClient();
    const now = new Date().toISOString();

    if (stripe) {
      const appUrl =
        process.env.APP_URL || `${req.protocol}://${req.get('host') ?? 'localhost:3000'}`;
      const checkoutSession = await stripe.checkout.sessions.create({
        mode: 'payment',
        customer_email: user.email,
        line_items: [
          {
            price_data: {
              currency: asset.currency.toLowerCase(),
              product_data: {
                name: asset.title,
                description: `VogueVault Encrypted Edition (${asset.category})`,
              },
              unit_amount: asset.priceCents,
            },
            quantity: 1,
          },
        ],
        metadata: { assetId: asset.id, buyerId: user.id },
        success_url: `${appUrl}/?slug=${asset.slug}&checkout=success`,
        cancel_url: `${appUrl}/?slug=${asset.slug}&checkout=cancelled`,
      });

      vaultStore.state.orders.push({
        id: `ord_${crypto.randomUUID()}`,
        buyerId: user.id,
        assetId: asset.id,
        provider: 'STRIPE',
        providerOrderId: checkoutSession.id,
        providerPaymentId: null,
        amountCents: asset.priceCents,
        platformFeeCents: Math.round(asset.priceCents * 0.1),
        currency: asset.currency,
        status: 'PENDING',
        createdAt: now,
        updatedAt: now,
      });

      vaultStore.recordAnalytics({
        assetId: asset.id,
        creatorId: asset.creatorId,
        userId: user.id,
        eventType: 'CHECKOUT_START',
      });

      res.json({ mode: 'live', checkoutUrl: checkoutSession.url });
      return;
    }

    // Sandbox test settlement when STRIPE_SECRET_KEY is not configured
    const providerOrderId = `cs_sandbox_${crypto.randomUUID()}`;
    vaultStore.state.orders.push({
      id: `ord_${crypto.randomUUID()}`,
      buyerId: user.id,
      assetId: asset.id,
      provider: 'STRIPE',
      providerOrderId,
      providerPaymentId: null,
      amountCents: asset.priceCents,
      platformFeeCents: Math.round(asset.priceCents * 0.1),
      currency: asset.currency,
      status: 'PENDING',
      createdAt: now,
      updatedAt: now,
    });
    vaultStore.recordAnalytics({
      assetId: asset.id,
      creatorId: asset.creatorId,
      userId: user.id,
      eventType: 'CHECKOUT_START',
    });

    res.json({ mode: 'sandbox', provider: 'STRIPE', providerOrderId });
  });

  app.post('/api/payments/paypal/create-order', requireAuth(), async (req: AuthedRequest, res) => {
    const parsed = z.object({ assetId: z.string().min(3) }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid asset identifier.' });
      return;
    }

    const { user } = req.auth!;
    const asset = vaultStore.state.assets.find(
      (a) => a.id === parsed.data.assetId && a.status === 'PUBLISHED' && !a.isFree
    );
    if (!asset) {
      res.status(400).json({ error: 'Vault edition unavailable for PayPal checkout.' });
      return;
    }

    const now = new Date().toISOString();
    if (isPayPalConfigured()) {
      const accessToken = await getPayPalAccessToken();
      const amountStr = (asset.priceCents / 100).toFixed(2);
      const createRes = await fetch(`${getPayPalBaseUrl()}/v2/checkout/orders`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          intent: 'CAPTURE',
          purchase_units: [
            {
              reference_id: asset.id,
              description: asset.title,
              amount: { currency_code: asset.currency, value: amountStr },
            },
          ],
        }),
      });
      if (!createRes.ok) {
        res.status(502).json({ error: 'Unable to initialize PayPal order.' });
        return;
      }
      const orderJson = (await createRes.json()) as {
        id: string;
        links?: Array<{ rel: string; href: string }>;
      };

      vaultStore.state.orders.push({
        id: `ord_${crypto.randomUUID()}`,
        buyerId: user.id,
        assetId: asset.id,
        provider: 'PAYPAL',
        providerOrderId: orderJson.id,
        providerPaymentId: null,
        amountCents: asset.priceCents,
        platformFeeCents: Math.round(asset.priceCents * 0.1),
        currency: asset.currency,
        status: 'PENDING',
        createdAt: now,
        updatedAt: now,
      });
      vaultStore.recordAnalytics({
        assetId: asset.id,
        creatorId: asset.creatorId,
        userId: user.id,
        eventType: 'CHECKOUT_START',
      });

      const approveUrl = orderJson.links?.find((l) => l.rel === 'approve')?.href ?? null;
      res.json({ mode: 'live', orderId: orderJson.id, approveUrl });
      return;
    }

    const providerOrderId = `pp_sandbox_${crypto.randomUUID()}`;
    vaultStore.state.orders.push({
      id: `ord_${crypto.randomUUID()}`,
      buyerId: user.id,
      assetId: asset.id,
      provider: 'PAYPAL',
      providerOrderId,
      providerPaymentId: null,
      amountCents: asset.priceCents,
      platformFeeCents: Math.round(asset.priceCents * 0.1),
      currency: asset.currency,
      status: 'PENDING',
      createdAt: now,
      updatedAt: now,
    });
    vaultStore.recordAnalytics({
      assetId: asset.id,
      creatorId: asset.creatorId,
      userId: user.id,
      eventType: 'CHECKOUT_START',
    });

    res.json({ mode: 'sandbox', provider: 'PAYPAL', orderId: providerOrderId });
  });

  app.post('/api/payments/paypal/capture-order', requireAuth(), async (req: AuthedRequest, res) => {
    const parsed = z.object({ orderId: z.string().min(5) }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid PayPal orderId.' });
      return;
    }

    const { user } = req.auth!;
    const order = vaultStore.state.orders.find(
      (o) => o.providerOrderId === parsed.data.orderId && o.buyerId === user.id
    );
    if (!order) {
      res.status(404).json({ error: 'Order not found for authenticated account.' });
      return;
    }

    const { ipAddress, userAgent } = getClientMeta(req);
    if (isPayPalConfigured()) {
      const accessToken = await getPayPalAccessToken();
      const capRes = await fetch(
        `${getPayPalBaseUrl()}/v2/checkout/orders/${encodeURIComponent(parsed.data.orderId)}/capture`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json',
          },
        }
      );
      const capJson = (await capRes.json()) as {
        status?: string;
        purchase_units?: Array<{ payments?: { captures?: Array<{ id: string }> } }>;
      };
      if (!capRes.ok || capJson.status !== 'COMPLETED') {
        res.status(402).json({ error: `PayPal capture status: ${capJson.status ?? 'FAILED'}` });
        return;
      }

      const captureId =
        capJson.purchase_units?.[0]?.payments?.captures?.[0]?.id ?? parsed.data.orderId;
      fulfillOrderIdempotently({
        providerOrderId: parsed.data.orderId,
        providerPaymentId: captureId,
        provider: 'PAYPAL',
        ipAddress,
        userAgent,
      });
      res.json({ status: 'COMPLETED' });
      return;
    }

    fulfillOrderIdempotently({
      providerOrderId: parsed.data.orderId,
      providerPaymentId: `cap_sandbox_${crypto.randomUUID()}`,
      provider: 'PAYPAL',
      ipAddress,
      userAgent,
    });
    res.json({ status: 'COMPLETED' });
  });

  app.post('/api/payments/sandbox/confirm', requireAuth(), (req: AuthedRequest, res) => {
    const parsed = z.object({ providerOrderId: z.string().min(5) }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid sandbox order reference.' });
      return;
    }

    const { user } = req.auth!;
    const order = vaultStore.state.orders.find(
      (o) => o.providerOrderId === parsed.data.providerOrderId && o.buyerId === user.id
    );
    if (!order) {
      res.status(404).json({ error: 'Pending order not found.' });
      return;
    }

    if (order.provider === 'STRIPE' && process.env.STRIPE_SECRET_KEY) {
      res.status(403).json({ error: 'Live Stripe mode active; sandbox confirmation disabled.' });
      return;
    }
    if (order.provider === 'PAYPAL' && isPayPalConfigured()) {
      res.status(403).json({ error: 'Live PayPal mode active; sandbox confirmation disabled.' });
      return;
    }

    const { ipAddress, userAgent } = getClientMeta(req);
    fulfillOrderIdempotently({
      providerOrderId: order.providerOrderId,
      providerPaymentId: `sbx_pay_${crypto.randomUUID()}`,
      provider: order.provider,
      ipAddress,
      userAgent,
    });

    res.json({ status: 'COMPLETED' });
  });

  // --- Creator Analytics ---
  app.get(
    '/api/analytics',
    requireAuth({ roles: ['CREATOR', 'ADMIN'], requireMfa: true }),
    (req: AuthedRequest, res) => {
      const { user } = req.auth!;
      const isAdmin = user.role === 'ADMIN';

      const events = vaultStore.state.analyticsEvents.filter((e) =>
        isAdmin ? true : e.creatorId === user.id
      );
      const purchaseEvents = events.filter((e) => e.eventType === 'PURCHASE');
      const grossRevenueCents = purchaseEvents.reduce((sum, e) => sum + e.revenueCents, 0);

      const funnel: Record<string, number> = {
        VIEW: 0,
        CHECKOUT_START: 0,
        PURCHASE: 0,
        DOWNLOAD: 0,
      };
      for (const e of events) {
        funnel[e.eventType] = (funnel[e.eventType] ?? 0) + 1;
      }

      const myAssets = vaultStore.state.assets
        .filter((a) => (isAdmin ? true : a.creatorId === user.id))
        .map((a) => ({
          id: a.id,
          title: a.title,
          slug: a.slug,
          category: a.category,
          priceCents: a.priceCents,
          isFree: a.isFree,
          isHipaaPhi: a.isHipaaPhi,
          ordersCount: vaultStore.state.orders.filter(
            (o) => o.assetId === a.id && o.status === 'COMPLETED'
          ).length,
          grantsCount: vaultStore.state.accessGrants.filter((g) => g.assetId === a.id).length,
        }));

      res.json({
        grossRevenueCents,
        totalSales: purchaseEvents.length,
        funnel,
        topAssets: myAssets,
      });
    }
  );

  // --- Notifications & SSE Stream ---
  app.get('/api/notifications', requireAuth(), (req: AuthedRequest, res) => {
    const { user } = req.auth!;
    const notifications = vaultStore.state.notifications
      .filter((n) => n.userId === user.id)
      .slice(0, 25);
    res.json({ notifications });
  });

  app.patch('/api/notifications', requireAuth(), (req: AuthedRequest, res) => {
    const parsed = z.object({ id: z.string().optional() }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid request.' });
      return;
    }
    const { user } = req.auth!;
    for (const n of vaultStore.state.notifications) {
      if (n.userId === user.id && (!parsed.data.id || n.id === parsed.data.id)) {
        n.read = true;
      }
    }
    vaultStore.persist();
    res.json({ ok: true });
  });

  app.get('/api/notifications/stream', requireAuth(), (req: AuthedRequest, res) => {
    const { user } = req.auth!;
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');

    const pushState = () => {
      const unreadCount = vaultStore.state.notifications.filter(
        (n) => n.userId === user.id && !n.read
      ).length;
      res.write(`data: ${JSON.stringify({ unreadCount })}\n\n`);
    };

    pushState();
    const timer = setInterval(pushState, 10_000);
    req.on('close', () => {
      clearInterval(timer);
    });
  });

  // --- Admin Governance & HIPAA Audit Trail ---
  app.get(
    '/api/admin/overview',
    requireAuth({ roles: ['ADMIN'], requireMfa: true }),
    (_req: AuthedRequest, res) => {
      const users = vaultStore.state.users.map((u) => ({
        id: u.id,
        name: u.name,
        email: u.email,
        role: u.role,
        mfaEnabled: u.mfaEnabled,
        isSuspended: u.isSuspended,
        createdAt: u.createdAt,
      }));

      const completedOrders = vaultStore.state.orders.filter((o) => o.status === 'COMPLETED');
      const totalAmountCents = completedOrders.reduce((s, o) => s + o.amountCents, 0);
      const totalFeesCents = completedOrders.reduce((s, o) => s + o.platformFeeCents, 0);

      res.json({
        users,
        auditLogs: vaultStore.state.auditLogs.slice(0, 80),
        platformRevenue: {
          totalAmountCents,
          totalFeesCents,
          ordersCount: completedOrders.length,
        },
      });
    }
  );

  app.patch(
    '/api/admin/users/:id',
    requireAuth({ roles: ['ADMIN'], requireMfa: true }),
    (req: AuthedRequest, res) => {
      const parsed = z
        .object({
          role: z.enum(['CLIENT', 'CREATOR', 'ADMIN']).optional(),
          isSuspended: z.boolean().optional(),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid governance update payload.' });
        return;
      }

      const target = vaultStore.findUserById(req.params.id);
      if (!target) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }

      if (parsed.data.role !== undefined) target.role = parsed.data.role;
      if (parsed.data.isSuspended !== undefined) target.isSuspended = parsed.data.isSuspended;
      target.updatedAt = new Date().toISOString();
      vaultStore.persist();

      const { user } = req.auth!;
      const { ipAddress, userAgent } = getClientMeta(req);
      vaultStore.recordAudit({
        actorId: user.id,
        actorEmail: user.email,
        actorRole: user.role,
        action: 'ADMIN_USER_UPDATED',
        resourceType: 'User',
        resourceId: target.id,
        ipAddress,
        userAgent,
        metadata: parsed.data,
      });

      res.json({
        user: {
          id: target.id,
          email: target.email,
          role: target.role,
          isSuspended: target.isSuspended,
        },
      });
    }
  );

  // Vite Dev Middleware or Production Static Dist
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`VogueVault server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start VogueVault server:', err);
  process.exit(1);
});
