import { isEncryptedVaultEnvelope, isValidVaultDatabase } from './crypto';
import { createDemoVault } from './seed';
import type { EncryptedVaultEnvelope, ThemePreference, VaultDatabase } from './types';

/**
 * Legacy key used by an earlier preview build that persisted plaintext JSON.
 * Detected non-destructively on startup so existing user entries are preserved in memory
 * until encrypted migration succeeds or the user explicitly confirms removal.
 */
export const LEGACY_PLAINTEXT_VAULT_STORAGE_KEY = 'keepassxc_nimi_vault_v1';
export const LOCKED_ENVELOPE_STORAGE_KEY = 'keepassxc_nimi_locked_envelope_v1';
export const THEME_STORAGE_KEY = 'keepassxc_nimi_theme_v1';

export class VaultStorageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VaultStorageError';
  }
}

export interface LegacyPlaintextStorageInspection {
  readonly hasLegacyPlaintextInStorage: boolean;
  readonly legacyVaultRecoverable: VaultDatabase | null;
}

export interface PersistedVaultBootstrap {
  readonly vault: VaultDatabase | null;
  readonly lockedEnvelope: EncryptedVaultEnvelope | null;
  readonly hasLegacyPlaintextInStorage: boolean;
  readonly legacyVaultRecoverable: VaultDatabase | null;
  readonly loadedFromLegacyPlaintext: boolean;
}

export interface SaveLockedEnvelopeOptions {
  readonly clearLegacyPlaintext?: boolean;
}

function formatStorageFailure(err: unknown): string {
  if (err instanceof Error) {
    const name = err.name && err.name !== 'Error' ? err.name : '';
    const msg = err.message?.trim() ?? '';
    if (name && msg && !msg.includes(name)) {
      return `${name}: ${msg}`;
    }
    return msg || name || 'storage operation failed';
  }
  return String(err || 'storage operation failed');
}

function requireLocalStorage(): Storage {
  if (typeof window === 'undefined' || !window.localStorage) {
    throw new VaultStorageError(
      'Browser localStorage is unavailable; encrypted vault cannot be persisted.',
    );
  }
  return window.localStorage;
}

/**
 * Non-destructively inspects whether a legacy unencrypted vault key exists in localStorage
 * and whether its JSON payload is a valid VaultDatabase. Never modifies or deletes storage.
 */
export function inspectLegacyPlaintextVault(): LegacyPlaintextStorageInspection {
  if (typeof window === 'undefined' || !window.localStorage) {
    return {
      hasLegacyPlaintextInStorage: false,
      legacyVaultRecoverable: null,
    };
  }

  let rawLegacy: string | null;
  try {
    rawLegacy = window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY);
  } catch {
    return {
      hasLegacyPlaintextInStorage: false,
      legacyVaultRecoverable: null,
    };
  }

  if (rawLegacy === null) {
    return {
      hasLegacyPlaintextInStorage: false,
      legacyVaultRecoverable: null,
    };
  }

  try {
    const parsed = JSON.parse(rawLegacy) as unknown;
    if (isValidVaultDatabase(parsed)) {
      return {
        hasLegacyPlaintextInStorage: true,
        legacyVaultRecoverable: parsed,
      };
    }
  } catch {
    // Legacy key exists in localStorage with unparseable JSON; keep untouched until user removes it
  }

  return {
    hasLegacyPlaintextInStorage: true,
    legacyVaultRecoverable: null,
  };
}

/**
 * Loads initial vault bootstrap state without ever writing plaintext or deleting legacy data.
 */
export function loadPersistedVaultState(): PersistedVaultBootstrap {
  if (typeof window === 'undefined' || !window.localStorage) {
    return {
      vault: createDemoVault(),
      lockedEnvelope: null,
      hasLegacyPlaintextInStorage: false,
      legacyVaultRecoverable: null,
      loadedFromLegacyPlaintext: false,
    };
  }

  const legacy = inspectLegacyPlaintextVault();

  // Only encrypted AES-256-GCM envelopes are ever persisted by current builds; start locked when valid
  let rawEnvelope: string | null = null;
  try {
    rawEnvelope = window.localStorage.getItem(LOCKED_ENVELOPE_STORAGE_KEY);
  } catch {
    rawEnvelope = null;
  }

  if (rawEnvelope) {
    try {
      const parsed = JSON.parse(rawEnvelope) as unknown;
      if (isEncryptedVaultEnvelope(parsed)) {
        return {
          vault: null,
          lockedEnvelope: parsed,
          hasLegacyPlaintextInStorage: legacy.hasLegacyPlaintextInStorage,
          legacyVaultRecoverable: legacy.legacyVaultRecoverable,
          loadedFromLegacyPlaintext: false,
        };
      }
    } catch {
      // Ignore corrupt envelope and check recoverable legacy vault or ephemeral demo fallback
    }
  }

  // If no valid encrypted envelope exists and legacy plaintext vault is recoverable,
  // load the user's legacy entries into memory while keeping localStorage untouched.
  if (legacy.legacyVaultRecoverable) {
    return {
      vault: legacy.legacyVaultRecoverable,
      lockedEnvelope: null,
      hasLegacyPlaintextInStorage: true,
      legacyVaultRecoverable: legacy.legacyVaultRecoverable,
      loadedFromLegacyPlaintext: true,
    };
  }

  // Ephemeral demo vault stays strictly in memory (never written to localStorage)
  return {
    vault: createDemoVault(),
    lockedEnvelope: null,
    hasLegacyPlaintextInStorage: legacy.hasLegacyPlaintextInStorage,
    legacyVaultRecoverable: null,
    loadedFromLegacyPlaintext: false,
  };
}

/**
 * Explicitly removes the legacy unencrypted vault key from localStorage and verifies removal.
 * Must only be called after verified encrypted migration or explicit user confirmation.
 */
export function removeLegacyPlaintextVault(): void {
  const storage = requireLocalStorage();
  try {
    storage.removeItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY);
  } catch (err) {
    throw new VaultStorageError(
      `Failed to remove legacy unencrypted vault key (${formatStorageFailure(err)}).`,
    );
  }

  let remaining: string | null;
  try {
    remaining = storage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY);
  } catch (err) {
    throw new VaultStorageError(
      `Unable to verify removal of legacy unencrypted vault key (${formatStorageFailure(err)}).`,
    );
  }

  if (remaining !== null) {
    throw new VaultStorageError(
      'Storage verification failed: legacy unencrypted vault key is still present in localStorage.',
    );
  }
}

/**
 * Persists an AES-256-GCM EncryptedVaultEnvelope to localStorage and verifies immediate readback.
 * Fails closed by throwing VaultStorageError on missing storage, quota/security errors, or readback mismatch.
 * Removes LEGACY_PLAINTEXT_VAULT_STORAGE_KEY ONLY when options.clearLegacyPlaintext is true AND readback succeeded.
 */
export function saveLockedEnvelope(
  envelope: EncryptedVaultEnvelope,
  options?: SaveLockedEnvelopeOptions,
): void {
  if (!isEncryptedVaultEnvelope(envelope)) {
    throw new VaultStorageError('Refusing to persist malformed encrypted vault envelope.');
  }

  const storage = requireLocalStorage();
  const serialized = JSON.stringify(envelope);

  try {
    storage.setItem(LOCKED_ENVELOPE_STORAGE_KEY, serialized);
  } catch (err) {
    throw new VaultStorageError(
      `Failed to write encrypted vault to localStorage (${formatStorageFailure(err)}).`,
    );
  }

  let readbackRaw: string | null;
  try {
    readbackRaw = storage.getItem(LOCKED_ENVELOPE_STORAGE_KEY);
  } catch (err) {
    throw new VaultStorageError(
      `Failed to verify encrypted vault in localStorage (${formatStorageFailure(err)}).`,
    );
  }

  if (!readbackRaw) {
    throw new VaultStorageError(
      'Storage readback verification failed: encrypted vault envelope was not retained in localStorage.',
    );
  }

  let readbackParsed: unknown;
  try {
    readbackParsed = JSON.parse(readbackRaw);
  } catch {
    throw new VaultStorageError(
      'Storage readback verification failed: stored encrypted vault envelope is corrupted JSON.',
    );
  }

  if (
    !isEncryptedVaultEnvelope(readbackParsed) ||
    readbackParsed.ciphertextBase64 !== envelope.ciphertextBase64 ||
    readbackParsed.ivBase64 !== envelope.ivBase64 ||
    readbackParsed.saltBase64 !== envelope.saltBase64
  ) {
    throw new VaultStorageError(
      'Storage readback verification failed: persisted envelope does not match encrypted vault.',
    );
  }

  if (options?.clearLegacyPlaintext) {
    removeLegacyPlaintextVault();
  }
}

/**
 * Clears ONLY the encrypted locked envelope key when resetting to the ephemeral in-memory demo vault.
 * Never deletes LEGACY_PLAINTEXT_VAULT_STORAGE_KEY behind the user's back.
 */
export function clearLockedEnvelope(): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.removeItem(LOCKED_ENVELOPE_STORAGE_KEY);
  } catch {
    // Ignore storage access errors when clearing locked envelope
  }
}

export function loadThemePreference(): ThemePreference {
  if (typeof window === 'undefined' || !window.localStorage) return 'auto';
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (raw === 'light' || raw === 'dark' || raw === 'auto') {
      return raw;
    }
  } catch {
    // Ignore storage read errors
  }
  return 'auto';
}

export function saveThemePreference(theme: ThemePreference): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // Ignore storage errors for non-critical theme preference
  }
}
