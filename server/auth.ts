import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import { SignJWT, jwtVerify } from 'jose';
import { sha256Hex } from './vault-crypto';
import { vaultStore, type Role, type SessionRecord, type UserRecord } from './vault-store';

const EPHEMERAL_JWT_SECRET = crypto.randomBytes(32);
const HIPAA_IDLE_TIMEOUT_MS = 15 * 60 * 1000; // 15-minute HIPAA automatic logoff
const SESSION_MAX_AGE_SEC = 60 * 60 * 12; // 12 hours max lifetime

function getJwtSecret(): Uint8Array {
  const secret = process.env.JWT_SIGNING_SECRET;
  if (secret && secret.length >= 32) {
    return new TextEncoder().encode(secret);
  }
  return EPHEMERAL_JWT_SECRET;
}

export function getClientMeta(req: Request) {
  const ipAddress =
    (typeof req.headers['x-forwarded-for'] === 'string'
      ? req.headers['x-forwarded-for'].split(',')[0]?.trim()
      : undefined) ||
    req.ip ||
    '127.0.0.1';
  const userAgent =
    typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : 'unknown';
  return { ipAddress, userAgent };
}

export async function createAuthSession(req: Request, user: UserRecord, mfaVerified: boolean) {
  const { ipAddress, userAgent } = getClientMeta(req);
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = sha256Hex(rawToken);
  const now = Date.now();

  const session: SessionRecord = {
    id: `sess_${crypto.randomUUID()}`,
    userId: user.id,
    tokenHash,
    mfaVerified,
    ipAddress,
    userAgent,
    lastActiveAt: new Date(now).toISOString(),
    expiresAt: new Date(now + SESSION_MAX_AGE_SEC * 1000).toISOString(),
    revokedAt: null,
  };

  vaultStore.state.sessions.push(session);
  vaultStore.persist();

  const jwt = await new SignJWT({ sid: session.id, tok: rawToken })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime(`${SESSION_MAX_AGE_SEC}s`)
    .sign(getJwtSecret());

  return { session, token: jwt };
}

export async function verifyBearerSession(
  req: Request
): Promise<{ session: SessionRecord; user: UserRecord } | null> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const jwt = authHeader.slice('Bearer '.length).trim();
  if (!jwt) return null;

  try {
    const { payload } = await jwtVerify(jwt, getJwtSecret());
    const sid = typeof payload.sid === 'string' ? payload.sid : null;
    const tok = typeof payload.tok === 'string' ? payload.tok : null;
    if (!sid || !tok) return null;

    const session = vaultStore.state.sessions.find((s) => s.id === sid);
    if (!session || session.revokedAt || new Date(session.expiresAt).getTime() < Date.now()) {
      return null;
    }
    if (session.tokenHash !== sha256Hex(tok)) return null;

    const user = vaultStore.findUserById(session.userId);
    if (!user || user.isSuspended) return null;

    // Enforce HIPAA 15-minute idle timeout
    const lastActiveMs = new Date(session.lastActiveAt).getTime();
    if (Date.now() - lastActiveMs > HIPAA_IDLE_TIMEOUT_MS) {
      session.revokedAt = new Date().toISOString();
      vaultStore.persist();
      return null;
    }

    session.lastActiveAt = new Date().toISOString();
    vaultStore.persist();
    return { session, user };
  } catch {
    return null;
  }
}

export interface AuthedRequest extends Request {
  auth?: { session: SessionRecord; user: UserRecord };
}

export function requireAuth(options?: { roles?: Role[]; requireMfa?: boolean }) {
  return async (req: AuthedRequest, res: Response, next: NextFunction) => {
    const ctx = await verifyBearerSession(req);
    if (!ctx) {
      res.status(401).json({ error: 'Authentication required or session timed out.' });
      return;
    }

    if (options?.requireMfa && ctx.user.mfaEnabled && !ctx.session.mfaVerified) {
      res.status(403).json({ error: 'Multi-factor authenticator verification required.' });
      return;
    }

    if (
      options?.requireMfa &&
      (ctx.user.role === 'ADMIN' || ctx.user.role === 'CREATOR') &&
      !ctx.user.mfaEnabled
    ) {
      res.status(403).json({
        error: 'HIPAA policy requires TOTP MFA enrollment before accessing creator or governance tools.',
      });
      return;
    }

    if (options?.roles && !options.roles.includes(ctx.user.role)) {
      res.status(403).json({ error: 'Insufficient role permissions.' });
      return;
    }

    req.auth = ctx;
    next();
  };
}
