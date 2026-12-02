function toBase64(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export async function generateUserKeyPairAndWrap(passphrase: string) {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['wrapKey', 'unwrapKey']
  );

  const publicKeyJwk = JSON.stringify(await crypto.subtle.exportKey('jwk', keyPair.publicKey));
  const privateKeyPkcs8 = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const wrappingKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 210_000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const wrappedPriv = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    wrappingKey,
    privateKeyPkcs8
  );

  return {
    publicKeyJwk,
    wrappedPrivateKey: `${toBase64(iv)}.${toBase64(wrappedPriv)}`,
    keySaltBase64: toBase64(salt),
  };
}

export async function encryptFileForVault(file: File, creatorPublicKeyJwk: string) {
  const fileBuffer = await file.arrayBuffer();
  const digest = await crypto.subtle.digest('SHA-256', fileBuffer);
  const sha256Checksum = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  const dek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
    'encrypt',
    'decrypt',
  ]);
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, dek, fileBuffer);

  const rawDek = await crypto.subtle.exportKey('raw', dek);
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    JSON.parse(creatorPublicKeyJwk) as JsonWebKey,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['wrapKey']
  );
  const wrappedDekBuffer = await crypto.subtle.wrapKey('raw', dek, publicKey, { name: 'RSA-OAEP' });

  return {
    encryptedBlob: new Blob([ciphertext], { type: 'application/octet-stream' }),
    ivBase64: toBase64(iv),
    sha256Checksum,
    wrappedDekCreator: toBase64(wrappedDekBuffer),
    rawDekBase64: toBase64(rawDek),
  };
}

export async function decryptDownloadedVaultFile(params: {
  encryptedBuffer: ArrayBuffer;
  ivBase64: string;
  rawDekBase64: string;
  mimeType: string;
}) {
  const dekBytes = fromBase64(params.rawDekBase64);
  const ivBytes = fromBase64(params.ivBase64);

  const dek = await crypto.subtle.importKey(
    'raw',
    dekBytes.buffer.slice(dekBytes.byteOffset, dekBytes.byteOffset + dekBytes.byteLength) as ArrayBuffer,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: ivBytes.buffer.slice(ivBytes.byteOffset, ivBytes.byteOffset + ivBytes.byteLength) as ArrayBuffer,
    },
    dek,
    params.encryptedBuffer
  );

  const digest = await crypto.subtle.digest('SHA-256', plaintext);
  const verifiedSha256 = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  return {
    blob: new Blob([plaintext], { type: params.mimeType }),
    verifiedSha256,
  };
}
