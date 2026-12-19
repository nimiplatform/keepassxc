import { isEncryptedVaultEnvelope } from './crypto';
import { createDemoVault } from './seed';
import type { EncryptedVaultEnvelope, ThemePreference, VaultDatabase } from './types';

/**
 * Legacy key used by an earlier preview build that persisted plaintext JSON.
 * Always purged on startup and on every storage write so raw secrets are never stored in plaintext.
 */
export const LEGACY_PLAINTEXT_VAULT_STORAGE_KEY = 'keepassxc_nimi_vault_v1';
export const LOCKED_ENVELOPE_STORAGE_KEY = 'keepassxc_nimi_locked_envelope_v1';
export const THEME_STORAGE_KEY = 'keepassxc_nimi_theme_v1';

export interface PersistedVaultBootstrap {
  readonly vault: VaultDatabase | null;
  readonly lockedEnvelope: EncryptedVaultEnvelope | null;
}

export function purgeLegacyPlaintextVault(): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.removeItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY);
  } catch {
    // Ignore storage access errors gracefully
  }
}

export function loadPersistedVaultState(): PersistedVaultBootstrap {
  if (typeof window === 'undefined' || !window.localStorage) {
    return { vault: createDemoVault(), lockedEnvelope: null };
  }

  // Always wipe any legacy plaintext vault copy from browser storage
  purgeLegacyPlaintextVault();

  // Only encrypted AES-256-GCM envelopes are ever persisted; start locked when one is present
  const rawEnvelope = window.localStorage.getItem(LOCKED_ENVELOPE_STORAGE_KEY);
  if (rawEnvelope) {
    try {
      const parsed = JSON.parse(rawEnvelope) as unknown;
      if (isEncryptedVaultEnvelope(parsed)) {
        return { vault: null, lockedEnvelope: parsed };
      }
    } catch {
      // Ignore corrupt envelope and fall through to ephemeral in-memory demo
    }
  }

  // Unencrypted demo vault stays strictly in memory (never written to localStorage)
  return { vault: createDemoVault(), lockedEnvelope: null };
}

export function saveLockedEnvelope(envelope: EncryptedVaultEnvelope): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    purgeLegacyPlaintextVault();
    window.localStorage.setItem(LOCKED_ENVELOPE_STORAGE_KEY, JSON.stringify(envelope));
  } catch {
    // Ignore storage quota errors gracefully
  }
}

export function clearLockedEnvelope(): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  purgeLegacyPlaintextVault();
  window.localStorage.removeItem(LOCKED_ENVELOPE_STORAGE_KEY);
}

export function loadThemePreference(): ThemePreference {
  if (typeof window === 'undefined' || !window.localStorage) return 'auto';
  const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
  if (raw === 'light' || raw === 'dark' || raw === 'auto') {
    return raw;
  }
  return 'auto';
}

export function saveThemePreference(theme: ThemePreference): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // Ignore storage errors
  }
}
