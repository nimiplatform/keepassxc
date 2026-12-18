import { isEncryptedVaultEnvelope, isValidVaultDatabase } from './crypto';
import { createDemoVault } from './seed';
import type { EncryptedVaultEnvelope, ThemePreference, VaultDatabase } from './types';

export const VAULT_STORAGE_KEY = 'keepassxc_nimi_vault_v1';
export const LOCKED_ENVELOPE_STORAGE_KEY = 'keepassxc_nimi_locked_envelope_v1';
export const THEME_STORAGE_KEY = 'keepassxc_nimi_theme_v1';

export interface PersistedVaultBootstrap {
  readonly vault: VaultDatabase | null;
  readonly lockedEnvelope: EncryptedVaultEnvelope | null;
}

export function loadPersistedVaultState(): PersistedVaultBootstrap {
  if (typeof window === 'undefined' || !window.localStorage) {
    return { vault: createDemoVault(), lockedEnvelope: null };
  }

  // If a master-passphrase-protected encrypted envelope is stored, start locked
  const rawEnvelope = window.localStorage.getItem(LOCKED_ENVELOPE_STORAGE_KEY);
  if (rawEnvelope) {
    try {
      const parsed = JSON.parse(rawEnvelope) as unknown;
      if (isEncryptedVaultEnvelope(parsed)) {
        // Ensure plaintext copy is absent while locked
        window.localStorage.removeItem(VAULT_STORAGE_KEY);
        return { vault: null, lockedEnvelope: parsed };
      }
    } catch {
      // Ignore corrupt envelope and fall through
    }
  }

  const rawVault = window.localStorage.getItem(VAULT_STORAGE_KEY);
  if (rawVault) {
    try {
      const parsed = JSON.parse(rawVault) as unknown;
      if (isValidVaultDatabase(parsed)) {
        return { vault: parsed, lockedEnvelope: null };
      }
    } catch {
      // Ignore corrupt local state and fall back to demo vault
    }
  }

  const demo = createDemoVault();
  saveUnlockedVault(demo);
  return { vault: demo, lockedEnvelope: null };
}

export function saveUnlockedVault(vault: VaultDatabase): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(vault));
  } catch {
    // Ignore storage quota errors gracefully
  }
}

export function saveLockedEnvelope(envelope: EncryptedVaultEnvelope): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.setItem(LOCKED_ENVELOPE_STORAGE_KEY, JSON.stringify(envelope));
    // Always wipe plaintext copy from localStorage when locked
    window.localStorage.removeItem(VAULT_STORAGE_KEY);
  } catch {
    // Ignore storage quota errors gracefully
  }
}

export function clearLockedEnvelope(): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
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
