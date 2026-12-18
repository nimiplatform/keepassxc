import type { EncryptedVaultEnvelope, VaultDatabase } from './types';

export const VAULT_ENVELOPE_FORMAT = 'keepassxc-nimi-v1' as const;
export const VAULT_KDF_ALGORITHM = 'PBKDF2-SHA256' as const;
export const VAULT_CIPHER_ALGORITHM = 'AES-256-GCM' as const;
export const DEFAULT_PBKDF2_ITERATIONS = 210_000;
export const SALT_BYTE_LENGTH = 16;
export const IV_BYTE_LENGTH = 12;

export class VaultCryptoError extends Error {
  readonly code:
    | 'WEB_CRYPTO_UNAVAILABLE'
    | 'EMPTY_PASSPHRASE'
    | 'INVALID_ENVELOPE'
    | 'WRONG_PASSPHRASE_OR_CORRUPTED'
    | 'INVALID_VAULT_PAYLOAD';

  constructor(
    code:
      | 'WEB_CRYPTO_UNAVAILABLE'
      | 'EMPTY_PASSPHRASE'
      | 'INVALID_ENVELOPE'
      | 'WRONG_PASSPHRASE_OR_CORRUPTED'
      | 'INVALID_VAULT_PAYLOAD',
    message: string,
  ) {
    super(message);
    this.name = 'VaultCryptoError';
    this.code = code;
  }
}

function getWebCrypto(): Crypto {
  const webCrypto = globalThis.crypto;
  if (!webCrypto || !webCrypto.subtle || typeof webCrypto.getRandomValues !== 'function') {
    throw new VaultCryptoError(
      'WEB_CRYPTO_UNAVAILABLE',
      'Web Crypto API (crypto.subtle) is required for AES-256-GCM vault encryption.',
    );
  }
  return webCrypto;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(base64: string): Uint8Array<ArrayBuffer> {
  if (typeof base64 !== 'string' || !base64.trim()) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Missing base64 cryptographic field.');
  }
  try {
    const binary = atob(base64.trim());
    const buffer = new ArrayBuffer(binary.length);
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Malformed base64 encoding in vault envelope.');
  }
}

function toArrayBufferBytes(input: Uint8Array): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(input.byteLength);
  const copy = new Uint8Array(buffer);
  copy.set(input);
  return copy;
}

async function deriveAes256GcmKey(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
  usage: KeyUsage[],
): Promise<CryptoKey> {
  const webCrypto = getWebCrypto();
  const encoder = new TextEncoder();
  const passphraseBytes = toArrayBufferBytes(encoder.encode(passphrase));

  const keyMaterial = await webCrypto.subtle.importKey(
    'raw',
    passphraseBytes,
    { name: 'PBKDF2' },
    false,
    ['deriveKey'],
  );

  return webCrypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false,
    usage,
  );
}

export function isEncryptedVaultEnvelope(value: unknown): value is EncryptedVaultEnvelope {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const candidate = value as Record<string, unknown>;
  return (
    candidate.format === VAULT_ENVELOPE_FORMAT &&
    candidate.kdf === VAULT_KDF_ALGORITHM &&
    candidate.cipher === VAULT_CIPHER_ALGORITHM &&
    typeof candidate.iterations === 'number' &&
    Number.isInteger(candidate.iterations) &&
    candidate.iterations >= 10_000 &&
    candidate.iterations <= 5_000_000 &&
    typeof candidate.saltBase64 === 'string' &&
    candidate.saltBase64.length > 0 &&
    typeof candidate.ivBase64 === 'string' &&
    candidate.ivBase64.length > 0 &&
    typeof candidate.ciphertextBase64 === 'string' &&
    candidate.ciphertextBase64.length > 0 &&
    typeof candidate.vaultName === 'string' &&
    typeof candidate.entryCount === 'number' &&
    typeof candidate.exportedAt === 'string'
  );
}

export function isValidVaultDatabase(value: unknown): value is VaultDatabase {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  if (v.version !== 1) return false;
  if (typeof v.name !== 'string' || !v.name.trim()) return false;
  if (!Array.isArray(v.groups) || !Array.isArray(v.entries)) return false;
  return true;
}

/**
 * Encrypts a VaultDatabase using PBKDF2-SHA256 (default 210,000 iterations)
 * with a fresh random 16-byte salt, fresh random 12-byte IV, and AES-256-GCM.
 */
export async function encryptVault(
  vault: VaultDatabase,
  passphrase: string,
  options: { readonly iterations?: number; readonly now?: Date } = {},
): Promise<EncryptedVaultEnvelope> {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new VaultCryptoError(
      'EMPTY_PASSPHRASE',
      'A non-empty master passphrase is required to encrypt the vault.',
    );
  }

  const iterations = options.iterations ?? DEFAULT_PBKDF2_ITERATIONS;
  if (!Number.isInteger(iterations) || iterations < 10_000) {
    throw new VaultCryptoError(
      'INVALID_ENVELOPE',
      'PBKDF2 iteration count must be an integer >= 10,000.',
    );
  }

  const webCrypto = getWebCrypto();
  const salt = new Uint8Array(new ArrayBuffer(SALT_BYTE_LENGTH));
  const iv = new Uint8Array(new ArrayBuffer(IV_BYTE_LENGTH));
  webCrypto.getRandomValues(salt);
  webCrypto.getRandomValues(iv);

  const aesKey = await deriveAes256GcmKey(passphrase, salt, iterations, ['encrypt']);
  const plaintext = toArrayBufferBytes(new TextEncoder().encode(JSON.stringify(vault)));
  const encryptedBuffer = await webCrypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    aesKey,
    plaintext,
  );

  return {
    format: VAULT_ENVELOPE_FORMAT,
    kdf: VAULT_KDF_ALGORITHM,
    iterations,
    cipher: VAULT_CIPHER_ALGORITHM,
    saltBase64: bytesToBase64(salt),
    ivBase64: bytesToBase64(iv),
    ciphertextBase64: bytesToBase64(new Uint8Array(encryptedBuffer)),
    vaultName: vault.name,
    entryCount: vault.entries.length,
    exportedAt: (options.now ?? new Date()).toISOString(),
  };
}

/**
 * Decrypts and authenticates an EncryptedVaultEnvelope (.kpxc.json) using PBKDF2-SHA256 + AES-256-GCM.
 * Fails closed with VaultCryptoError('WRONG_PASSPHRASE_OR_CORRUPTED') on any mismatch or tampering.
 */
export async function decryptVault(
  envelope: EncryptedVaultEnvelope,
  passphrase: string,
): Promise<VaultDatabase> {
  if (!isEncryptedVaultEnvelope(envelope)) {
    throw new VaultCryptoError(
      'INVALID_ENVELOPE',
      'Invalid or unsupported encrypted KeePassXC vault envelope.',
    );
  }
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new VaultCryptoError(
      'EMPTY_PASSPHRASE',
      'Enter your master passphrase to unlock the vault.',
    );
  }

  const salt = base64ToBytes(envelope.saltBase64);
  const iv = base64ToBytes(envelope.ivBase64);
  const ciphertext = base64ToBytes(envelope.ciphertextBase64);

  if (salt.byteLength < 8 || iv.byteLength !== IV_BYTE_LENGTH || ciphertext.byteLength < 17) {
    throw new VaultCryptoError(
      'INVALID_ENVELOPE',
      'Encrypted vault envelope has invalid salt, IV, or ciphertext length.',
    );
  }

  const webCrypto = getWebCrypto();
  const aesKey = await deriveAes256GcmKey(passphrase, salt, envelope.iterations, ['decrypt']);

  let decryptedBuffer: ArrayBuffer;
  try {
    decryptedBuffer = await webCrypto.subtle.decrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      aesKey,
      ciphertext,
    );
  } catch {
    throw new VaultCryptoError(
      'WRONG_PASSPHRASE_OR_CORRUPTED',
      'Incorrect master passphrase or corrupted vault ciphertext (AES-GCM authentication failed).',
    );
  }

  let parsed: unknown;
  try {
    const jsonText = new TextDecoder().decode(decryptedBuffer);
    parsed = JSON.parse(jsonText);
  } catch {
    throw new VaultCryptoError(
      'INVALID_VAULT_PAYLOAD',
      'Decrypted vault payload is not valid JSON.',
    );
  }

  if (!isValidVaultDatabase(parsed)) {
    throw new VaultCryptoError(
      'INVALID_VAULT_PAYLOAD',
      'Decrypted vault payload does not match KeePassXC schema v1.',
    );
  }

  return parsed;
}
