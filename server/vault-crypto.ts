import crypto from 'node:crypto';

const EPHEMERAL_MASTER_KEY = crypto.randomBytes(32);

function getMasterKey(): Buffer {
  const hex = process.env.VAULT_MASTER_KEY_HEX;
  if (hex && /^[0-9a-fA-F]{64}$/.test(hex)) {
    return Buffer.from(hex, 'hex');
  }
  return EPHEMERAL_MASTER_KEY;
}

export function encryptServerEnvelope(plaintext: string): string {
  const key = getMasterKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${iv.toString('base64')}.${authTag.toString('base64')}.${encrypted.toString('base64')}`;
}

export function decryptServerEnvelope(payload: string): string {
  const key = getMasterKey();
  const parts = payload.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed encrypted envelope.');
  }
  const [ivB64, tagB64, dataB64] = parts;
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataB64, 'base64')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

// --- RFC 6238 TOTP MFA ---
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateTotpSecret(bytes = 20): string {
  const buf = crypto.randomBytes(bytes);
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32ToBuffer(base32: string): Buffer {
  const clean = base32.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function hotp(secret: string, counter: number): string {
  const key = base32ToBuffer(secret);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return (code % 1_000_000).toString().padStart(6, '0');
}

export function verifyTotp(secret: string, token: string, window = 1): boolean {
  const cleanToken = token.trim();
  if (!/^\d{6}$/.test(cleanToken)) return false;
  const currentStep = Math.floor(Date.now() / 1000 / 30);
  for (let delta = -window; delta <= window; delta++) {
    const expected = hotp(secret, currentStep + delta);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(cleanToken))) {
      return true;
    }
  }
  return false;
}

export function buildOtpAuthUri(email: string, secret: string): string {
  const label = encodeURIComponent(`VogueVault:${email}`);
  const issuer = encodeURIComponent('VogueVault');
  return `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
}

// --- AWS S3 SigV4 Presigner (used when HIPAA_S3_* env vars are configured) ---
export function isHipaaS3Configured(): boolean {
  return Boolean(
    process.env.HIPAA_S3_BUCKET &&
      process.env.HIPAA_S3_ACCESS_KEY_ID &&
      process.env.HIPAA_S3_SECRET_ACCESS_KEY
  );
}

function hmacSha256(key: crypto.BinaryLike, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

function getAwsSigningKey(secretKey: string, dateStamp: string, region: string, service: string) {
  const kDate = hmacSha256(`AWS4${secretKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  return hmacSha256(kService, 'aws4_request');
}

export function createHipaaS3PresignedUrl(params: {
  method: 'PUT' | 'GET';
  objectKey: string;
  expiresInSeconds?: number;
}) {
  const bucket = process.env.HIPAA_S3_BUCKET!;
  const region = process.env.HIPAA_S3_REGION ?? 'us-east-1';
  const accessKeyId = process.env.HIPAA_S3_ACCESS_KEY_ID!;
  const secretAccessKey = process.env.HIPAA_S3_SECRET_ACCESS_KEY!;
  const kmsKeyId = process.env.HIPAA_S3_KMS_KEY_ID;

  const expires = params.expiresInSeconds ?? 60;
  const host = `${bucket}.s3.${region}.amazonaws.com`;
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;

  const encodedKey = params.objectKey
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');

  const queryParams = new URLSearchParams({
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${accessKeyId}/${credentialScope}`,
    'X-Amz-Date': amzDate,
    'X-Amz-Expires': String(expires),
    'X-Amz-SignedHeaders':
      params.method === 'PUT' && kmsKeyId
        ? 'host;x-amz-server-side-encryption;x-amz-server-side-encryption-aws-kms-key-id'
        : 'host',
  });

  const sortedQuery = Array.from(queryParams.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');

  let canonicalHeaders = `host:${host}\n`;
  let signedHeaders = 'host';

  if (params.method === 'PUT' && kmsKeyId) {
    canonicalHeaders =
      `host:${host}\n` +
      `x-amz-server-side-encryption:aws:kms\n` +
      `x-amz-server-side-encryption-aws-kms-key-id:${kmsKeyId}\n`;
    signedHeaders = 'host;x-amz-server-side-encryption;x-amz-server-side-encryption-aws-kms-key-id';
  }

  const canonicalRequest = [
    params.method,
    `/${encodedKey}`,
    sortedQuery,
    canonicalHeaders,
    signedHeaders,
    'UNSIGNED-PAYLOAD',
  ].join('\n');

  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256Hex(canonicalRequest)].join(
    '\n'
  );

  const signingKey = getAwsSigningKey(secretAccessKey, dateStamp, region, 's3');
  const signature = crypto
    .createHmac('sha256', signingKey)
    .update(stringToSign, 'utf8')
    .digest('hex');

  return {
    url: `https://${host}/${encodedKey}?${sortedQuery}&X-Amz-Signature=${signature}`,
    requiredHeaders:
      params.method === 'PUT' && kmsKeyId
        ? {
            'x-amz-server-side-encryption': 'aws:kms',
            'x-amz-server-side-encryption-aws-kms-key-id': kmsKeyId,
          }
        : {},
  };
}

// --- Local Signed Storage Token (HMAC-signed 60s single-purpose URL for encrypted blobs) ---
export function createLocalStorageToken(params: {
  method: 'PUT' | 'GET';
  objectKey: string;
  expiresInSeconds?: number;
}): string {
  const exp = Date.now() + (params.expiresInSeconds ?? 60) * 1000;
  const payload = Buffer.from(
    JSON.stringify({ method: params.method, objectKey: params.objectKey, exp }),
    'utf8'
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', getMasterKey()).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

export function verifyLocalStorageToken(
  token: string,
  expectedMethod: 'PUT' | 'GET'
): { objectKey: string } | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', getMasterKey()).update(payload).digest('base64url');
  if (sig.length !== expectedSig.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig))) return null;

  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      method?: string;
      objectKey?: string;
      exp?: number;
    };
    if (parsed.method !== expectedMethod) return null;
    if (!parsed.exp || parsed.exp < Date.now()) return null;
    if (!parsed.objectKey) return null;
    return { objectKey: parsed.objectKey };
  } catch {
    return null;
  }
}
