import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Code2,
  Database,
  Download,
  Folder,
  FolderPlus,
  KeyRound,
  Landmark,
  Lock,
  Mail,
  Moon,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Star,
  Sun,
  SunMoon,
  Terminal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { DEFAULT_PBKDF2_ITERATIONS, encryptVault } from '@/core/crypto';
import { exportVaultToPlainJson } from '@/core/portability';
import { createDemoVault } from '@/core/seed';
import { analyzePasswordEntropy, auditVaultHealth } from '@/core/security';
import {
  clearLockedEnvelope,
  inspectLegacyPlaintextVault,
  loadPersistedVaultState,
  loadThemePreference,
  removeLegacyPlaintextVault,
  saveLockedEnvelope,
  saveThemePreference,
  type PersistedVaultBootstrap,
} from '@/core/storage';
import type {
  EncryptedVaultEnvelope,
  GroupIconId,
  ThemePreference,
  VaultDatabase,
  VaultEntry,
  VaultGroup,
} from '@/core/types';
import { attachKeePassAuditIntegrationProvider } from '@/nimi/audit-provider';
import {
  attachPassiveNimiLifecycle,
  type NimiShellElement,
  type RequireRuntimeFn,
} from '@/nimi/runtime';
import { EntryInspector } from './components/EntryInspector';
import { KeePassLogo } from './components/KeePassLogo';
import { LockScreen } from './components/LockScreen';
import { PasswordGeneratorView } from './components/PasswordGeneratorView';
import { SecurityAdvisorDrawer } from './components/SecurityAdvisorDrawer';
import { SecurityAuditView } from './components/SecurityAuditView';
import {
  LockPassphraseModal,
  NewEntryModal,
  PortabilityModal,
  triggerDownload,
} from './components/VaultModals';

type ActiveTab = 'vault' | 'generator' | 'audit';
type SmartFilter = 'all' | 'favorites' | 'totp' | 'issues';
type ToastTone = 'neutral' | 'error';

export interface AppProps {
  readonly initialVault?: VaultDatabase;
  readonly initialLockedEnvelope?: EncryptedVaultEnvelope | null;
  readonly kdfIterations?: number;
  readonly requireRuntimeFn?: RequireRuntimeFn;
  readonly shell?: NimiShellElement | null;
}

function renderGroupIcon(icon: GroupIconId): React.ReactNode {
  switch (icon) {
    case 'mail':
      return <Mail className="h-3.5 w-3.5 shrink-0" />;
    case 'landmark':
      return <Landmark className="h-3.5 w-3.5 shrink-0" />;
    case 'code':
      return <Code2 className="h-3.5 w-3.5 shrink-0" />;
    case 'terminal':
      return <Terminal className="h-3.5 w-3.5 shrink-0" />;
    case 'key-round':
      return <KeyRound className="h-3.5 w-3.5 shrink-0" />;
    case 'shield':
      return <Shield className="h-3.5 w-3.5 shrink-0" />;
    default:
      return <Folder className="h-3.5 w-3.5 shrink-0" />;
  }
}

function formatHost(url: string): string {
  if (!url) return '';
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}

export const App: React.FC<AppProps> = ({
  initialVault,
  initialLockedEnvelope,
  kdfIterations,
  requireRuntimeFn,
  shell,
}) => {
  const bootstrap = useMemo<PersistedVaultBootstrap>(() => {
    if (initialVault !== undefined || initialLockedEnvelope !== undefined) {
      const legacy = inspectLegacyPlaintextVault();
      return {
        vault: initialVault ?? null,
        lockedEnvelope: initialLockedEnvelope ?? null,
        hasLegacyPlaintextInStorage: legacy.hasLegacyPlaintextInStorage,
        legacyVaultRecoverable: legacy.legacyVaultRecoverable,
        loadedFromLegacyPlaintext: false,
      };
    }
    return loadPersistedVaultState();
  }, [initialVault, initialLockedEnvelope]);

  const [vault, setVault] = useState<VaultDatabase | null>(bootstrap.vault);
  const [lockedEnvelope, setLockedEnvelope] = useState<EncryptedVaultEnvelope | null>(
    bootstrap.lockedEnvelope,
  );
  const [activePassphrase, setActivePassphrase] = useState<string | null>(null);
  const [activeKdfIterations, setActiveKdfIterations] = useState<number>(
    () => kdfIterations ?? bootstrap.lockedEnvelope?.iterations ?? DEFAULT_PBKDF2_ITERATIONS,
  );

  const [hasLegacyPlaintextInStorage, setHasLegacyPlaintextInStorage] = useState<boolean>(
    bootstrap.hasLegacyPlaintextInStorage,
  );
  const [legacyVaultRecoverable, setLegacyVaultRecoverable] = useState<VaultDatabase | null>(
    bootstrap.legacyVaultRecoverable,
  );
  const [loadedFromLegacyPlaintext, setLoadedFromLegacyPlaintext] = useState<boolean>(
    bootstrap.loadedFromLegacyPlaintext,
  );
  const [confirmRemoveLegacy, setConfirmRemoveLegacy] = useState(false);

  const [persistenceError, setPersistenceError] = useState<string | null>(null);
  const [relocking, setRelocking] = useState(false);

  const [activeTab, setActiveTab] = useState<ActiveTab>('vault');
  const [selectedGroupId, setSelectedGroupId] = useState<string | null>(null);
  const [smartFilter, setSmartFilter] = useState<SmartFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(
    () => bootstrap.vault?.entries[0]?.id ?? null,
  );

  const [advisorOpen, setAdvisorOpen] = useState(false);
  const [lockModalOpen, setLockModalOpen] = useState(false);
  const [portabilityOpen, setPortabilityOpen] = useState(false);
  const [newEntryOpen, setNewEntryOpen] = useState(false);
  const [addingGroup, setAddingGroup] = useState(false);
  const [newGroupName, setNewGroupName] = useState('');

  const [theme, setTheme] = useState<ThemePreference>(() => loadThemePreference());
  const [toast, setToast] = useState<{
    readonly message: string;
    readonly tone: ToastTone;
  } | null>(null);

  const latestVaultRef = useRef<VaultDatabase | null>(bootstrap.vault);
  latestVaultRef.current = vault;
  const mutationRevisionRef = useRef<number>(0);

  const vaultStateRef = useRef<{
    vault: VaultDatabase | null;
    lockedEnvelope: EncryptedVaultEnvelope | null;
  }>({ vault, lockedEnvelope });
  vaultStateRef.current = { vault, lockedEnvelope };

  const toastTimerRef = useRef<number | null>(null);
  const showToast = (message: string, tone: ToastTone = 'neutral') => {
    setToast({ message, tone });
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, tone === 'error' ? 5000 : 2800);
  };

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const syncLegacyStorageState = () => {
    const legacy = inspectLegacyPlaintextVault();
    setHasLegacyPlaintextInStorage(legacy.hasLegacyPlaintextInStorage);
    setLegacyVaultRecoverable(legacy.legacyVaultRecoverable);
    if (!legacy.hasLegacyPlaintextInStorage) {
      setLoadedFromLegacyPlaintext(false);
      setConfirmRemoveLegacy(false);
    }
  };

  // Apply surface_tone: auto / light / dark
  useEffect(() => {
    saveThemePreference(theme);
    const root = document.documentElement;
    if (theme === 'auto') {
      root.removeAttribute('data-theme');
    } else {
      root.setAttribute('data-theme', theme);
    }
  }, [theme]);

  // Passive Nimi lifecycle & read-only aggregate audit integration provider
  // NEVER calls requireNimiRuntime() on startup; retains all local vault state across disconnects.
  useEffect(() => {
    const detachLifecycle = attachPassiveNimiLifecycle({
      shell,
    });
    const detachProvider = attachKeePassAuditIntegrationProvider({
      shell,
      reader: {
        readVaultState: () => vaultStateRef.current,
      },
    });
    return () => {
      detachLifecycle();
      detachProvider();
    };
  }, [shell]);

  const persistEncryptedMutation = async (
    targetVault: VaultDatabase,
    passphrase: string,
    iterations: number,
    revision: number,
    successMessage?: string,
  ): Promise<boolean> => {
    try {
      const env = await encryptVault(targetVault, passphrase, { iterations });
      // Monotonic revision check: discard stale completions so older writes never overwrite newer edits
      if (revision !== mutationRevisionRef.current || !latestVaultRef.current) {
        return false;
      }
      saveLockedEnvelope(env, { clearLegacyPlaintext: false });
      setLockedEnvelope(env);
      setPersistenceError(null);
      if (successMessage) {
        showToast(successMessage, 'neutral');
      }
      return true;
    } catch (err) {
      if (revision !== mutationRevisionRef.current) {
        return false;
      }
      const detail =
        err instanceof Error ? err.message : 'Unable to persist encrypted vault.';
      const failMsg = `Encrypted persistence failed: ${detail} Changes remain in memory only.`;
      setPersistenceError(failMsg);
      showToast(failMsg, 'error');
      return false;
    }
  };

  const commitVaultMutation = (
    updater: (prev: VaultDatabase) => VaultDatabase,
    successMessage?: string,
  ): boolean | Promise<boolean> => {
    const current = latestVaultRef.current;
    if (!current) {
      return false;
    }
    const nextVault = updater(current);
    latestVaultRef.current = nextVault;
    setVault(nextVault);
    const rev = ++mutationRevisionRef.current;

    if (!activePassphrase) {
      if (successMessage) {
        showToast(successMessage, 'neutral');
      }
      return true;
    }

    return persistEncryptedMutation(
      nextVault,
      activePassphrase,
      activeKdfIterations,
      rev,
      successMessage,
    );
  };

  const handleRetryEncryptedSave = async () => {
    const current = latestVaultRef.current;
    if (!current || !activePassphrase) return;
    const rev = ++mutationRevisionRef.current;
    await persistEncryptedMutation(
      current,
      activePassphrase,
      activeKdfIterations,
      rev,
      'Encrypted vault changes saved to localStorage.',
    );
  };

  const handleExportLegacyCopy = () => {
    const target = legacyVaultRecoverable ?? vault;
    if (!target) return;
    const json = exportVaultToPlainJson(target);
    const slug = target.name.toLowerCase().replace(/[^a-z0-9]+/gu, '-');
    triggerDownload(`${slug}-legacy-backup.vault.json`, json, 'application/json');
    showToast('Exported legacy vault backup (.json).', 'neutral');
  };

  const handleRemoveLegacyCopy = () => {
    try {
      removeLegacyPlaintextVault();
      syncLegacyStorageState();
      showToast('Removed legacy unencrypted copy from localStorage.', 'neutral');
    } catch (err) {
      const detail =
        err instanceof Error ? err.message : 'Unable to remove legacy unencrypted copy.';
      const failMsg = `Legacy storage removal failed: ${detail}`;
      setPersistenceError(failMsg);
      showToast(failMsg, 'error');
    }
  };

  const healthReport = useMemo(
    () => (vault ? auditVaultHealth(vault) : null),
    [vault],
  );

  const reportByEntryId = useMemo(() => {
    const map = new Map<string, NonNullable<typeof healthReport>['entryReports'][number]>();
    if (healthReport) {
      for (const item of healthReport.entryReports) {
        map.set(item.entryId, item);
      }
    }
    return map;
  }, [healthReport]);

  const filteredEntries = useMemo<readonly VaultEntry[]>(() => {
    if (!vault) return [];
    const q = searchQuery.trim().toLowerCase();

    return vault.entries.filter((entry) => {
      if (selectedGroupId && entry.groupId !== selectedGroupId) {
        return false;
      }
      if (!selectedGroupId) {
        if (smartFilter === 'favorites' && !entry.favorite) return false;
        if (smartFilter === 'totp' && !entry.totpSecret) return false;
        if (smartFilter === 'issues') {
          const rep = reportByEntryId.get(entry.id);
          if (!rep || rep.issues.length === 0) return false;
        }
      }
      if (!q) return true;
      const hay = [
        entry.title,
        entry.username,
        entry.url,
        entry.notes,
        ...entry.tags,
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [vault, selectedGroupId, smartFilter, searchQuery, reportByEntryId]);

  const selectedEntry = useMemo(
    () => vault?.entries.find((e) => e.id === selectedEntryId) ?? null,
    [vault, selectedEntryId],
  );

  const groupEntryCounts = useMemo(() => {
    const counts = new Map<string, number>();
    if (vault) {
      for (const e of vault.entries) {
        counts.set(e.groupId, (counts.get(e.groupId) ?? 0) + 1);
      }
    }
    return counts;
  }, [vault]);

  const issueCount = useMemo(
    () =>
      healthReport
        ? healthReport.entryReports.filter((r) => r.issues.length > 0).length
        : 0,
    [healthReport],
  );

  const handleUpdateEntry = (updated: VaultEntry, successMessage?: string) => {
    void commitVaultMutation(
      (prev) => ({
        ...prev,
        updatedAt: new Date().toISOString(),
        entries: prev.entries.map((e) => (e.id === updated.id ? updated : e)),
      }),
      successMessage,
    );
  };

  const handleDeleteEntry = (entryId: string) => {
    const current = latestVaultRef.current;
    if (!current) return;
    const remaining = current.entries.filter((e) => e.id !== entryId);
    setSelectedEntryId((curr) =>
      curr === entryId ? (remaining[0]?.id ?? null) : curr,
    );
    void commitVaultMutation(
      (prev) => ({
        ...prev,
        updatedAt: new Date().toISOString(),
        entries: prev.entries.filter((e) => e.id !== entryId),
      }),
      'Entry removed from local vault.',
    );
  };

  const handleAddEntry = (entry: VaultEntry): boolean | Promise<boolean> => {
    setSelectedGroupId(null);
    setSmartFilter('all');
    setSelectedEntryId(entry.id);
    setActiveTab('vault');
    return commitVaultMutation(
      (prev) => ({
        ...prev,
        updatedAt: new Date().toISOString(),
        entries: [entry, ...prev.entries],
      }),
      `Added "${entry.title}" to vault.`,
    );
  };

  const handleAddGroup = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = newGroupName.trim();
    if (!clean || !latestVaultRef.current) return;
    const id = `grp-${clean.toLowerCase().replace(/[^a-z0-9]+/gu, '-')}-${Date.now().toString(36).slice(-4)}`;
    const nextGroup: VaultGroup = {
      id,
      name: clean,
      icon: 'folder',
      description: `Custom group (${clean})`,
    };
    setNewGroupName('');
    setAddingGroup(false);
    setSelectedGroupId(id);
    void commitVaultMutation(
      (prev) => ({
        ...prev,
        updatedAt: new Date().toISOString(),
        groups: [...prev.groups, nextGroup],
      }),
      `Created group "${clean}".`,
    );
  };

  const handleApplyGeneratedPassword = (generated: string) => {
    if (!selectedEntry) return;
    const nowIso = new Date().toISOString();
    setActiveTab('vault');
    handleUpdateEntry(
      {
        ...selectedEntry,
        password: generated,
        updatedAt: nowIso,
        passwordChangedAt: nowIso,
      },
      `Applied new strong password to "${selectedEntry.title}".`,
    );
  };

  /**
   * Persists and verifies the encrypted envelope BEFORE clearing vault from memory or closing the lock modal.
   * Rethrows storage errors so LockPassphraseModal and handleQuickRelock fail closed with in-memory data intact.
   */
  const handleLockVault = (envelope: EncryptedVaultEnvelope) => {
    try {
      saveLockedEnvelope(envelope, { clearLegacyPlaintext: false });
    } catch (err) {
      const detail =
        err instanceof Error ? err.message : 'Unable to persist encrypted vault.';
      const failMsg = `Encrypted lock failed: ${detail} Vault remains unlocked in memory.`;
      setPersistenceError(failMsg);
      showToast(failMsg, 'error');
      throw err;
    }

    mutationRevisionRef.current += 1;
    latestVaultRef.current = null;
    syncLegacyStorageState();
    setPersistenceError(null);
    setLockedEnvelope(envelope);
    setVault(null);
    setActivePassphrase(null);
    setActiveKdfIterations(kdfIterations ?? envelope.iterations);
    setAdvisorOpen(false);
    setLockModalOpen(false);
    showToast('Vault encrypted (AES-256-GCM) and locked.', 'neutral');
  };

  const handleQuickRelock = async () => {
    if (!vault || relocking) return;
    if (!activePassphrase) {
      setLockModalOpen(true);
      return;
    }

    setRelocking(true);
    try {
      const env = await encryptVault(vault, activePassphrase, {
        iterations: activeKdfIterations,
      });
      handleLockVault(env);
    } catch (err) {
      // handleLockVault already updated persistenceError & toast when saveLockedEnvelope threw;
      // handle encryptVault failures cleanly as well without wiping in-memory vault.
      if (!(err instanceof Error && err.name === 'VaultStorageError')) {
        const detail =
          err instanceof Error ? err.message : 'Unable to encrypt vault.';
        const failMsg = `Encrypted lock failed: ${detail} Vault remains unlocked in memory.`;
        setPersistenceError(failMsg);
        showToast(failMsg, 'error');
      }
    } finally {
      setRelocking(false);
    }
  };

  const handleUnlockVault = (
    decrypted: VaultDatabase,
    passphrase: string,
    sourceEnvelope?: EncryptedVaultEnvelope,
  ) => {
    mutationRevisionRef.current += 1;
    latestVaultRef.current = decrypted;
    setVault(decrypted);
    setActivePassphrase(passphrase);
    if (sourceEnvelope) {
      setActiveKdfIterations(kdfIterations ?? sourceEnvelope.iterations);
      setLockedEnvelope(sourceEnvelope);
    }
    setPersistenceError(null);
    syncLegacyStorageState();
    setSelectedEntryId(decrypted.entries[0]?.id ?? null);
    showToast(`Unlocked "${decrypted.name}".`, 'neutral');
  };

  const handleResetToDemo = () => {
    clearLockedEnvelope();
    mutationRevisionRef.current += 1;
    const demo = createDemoVault();
    latestVaultRef.current = demo;
    setLockedEnvelope(null);
    setActivePassphrase(null);
    setPersistenceError(null);
    syncLegacyStorageState();
    setVault(demo);
    setSelectedGroupId(null);
    setSmartFilter('all');
    setSelectedEntryId(demo.entries[0]?.id ?? null);
    showToast('Restored ephemeral in-memory demo vault (not written to disk).', 'neutral');
  };

  const handleCycleTheme = () => {
    setTheme((prev) =>
      prev === 'auto' ? 'dark' : prev === 'dark' ? 'light' : 'auto',
    );
  };

  const renderToast = () =>
    toast ? (
      <div
        role="status"
        aria-live="polite"
        data-testid="kp-toast"
        className="fixed bottom-4 left-1/2 z-50 -translate-x-1/2 rounded-lg border px-4 py-2 text-xs font-medium shadow-lg"
        style={
          toast.tone === 'error'
            ? {
                backgroundColor: 'var(--kp-danger-soft)',
                borderColor: 'var(--kp-danger)',
                color: 'var(--kp-danger)',
              }
            : {
                backgroundColor: 'var(--kp-surface)',
                borderColor: 'var(--kp-accent-border)',
                color: 'var(--kp-text)',
              }
        }
      >
        {toast.message}
      </div>
    ) : null;

  // Locked screen when encrypted envelope is active and vault is closed
  if (!vault && lockedEnvelope) {
    return (
      <div className="relative h-full w-full">
        <LockScreen
          envelope={lockedEnvelope}
          onUnlock={handleUnlockVault}
          onResetToDemo={handleResetToDemo}
          hasLegacyPlaintextInStorage={hasLegacyPlaintextInStorage}
          legacyVaultRecoverable={legacyVaultRecoverable}
          onExportLegacyCopy={handleExportLegacyCopy}
          onRemoveLegacyCopy={handleRemoveLegacyCopy}
        />
        {renderToast()}
      </div>
    );
  }

  if (!vault || !healthReport) {
    return null;
  }

  const scoreTone =
    healthReport.score >= 85
      ? 'var(--kp-accent)'
      : healthReport.score >= 60
        ? 'var(--kp-warn)'
        : 'var(--kp-danger)';

  return (
    <div className="flex h-full w-full flex-col overflow-hidden">
      {/* Visible security notice: real password storage is paused pending native KeePassXC .kdbx support */}
      <div
        role="status"
        data-testid="kp-security-notice"
        className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-1.5 text-xs"
        style={{
          borderColor: 'var(--kp-warn)',
          backgroundColor: 'var(--kp-warn-soft)',
          color: 'var(--kp-text)',
        }}
      >
        <div className="flex items-center gap-2">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--kp-warn)' }} />
          <span>
            <strong>Demo &amp; audit only — do not store real passwords here.</strong>{' '}
            {activePassphrase
              ? 'Changes are saved only as an AES-256-GCM encrypted envelope; native KeePassXC .kdbx custody is paused.'
              : loadedFromLegacyPlaintext && hasLegacyPlaintextInStorage
                ? 'Legacy unencrypted vault data (keepassxc_nimi_vault_v1) was loaded into memory without deleting your saved copy. Lock with a master passphrase to migrate it to AES-256-GCM storage, or export a backup before removing the legacy copy.'
                : 'Unencrypted sessions stay in memory only and are never written to localStorage. Set a master passphrase to save encrypted.'}
          </span>
        </div>

        {hasLegacyPlaintextInStorage && (
          <div
            data-testid="kp-legacy-storage-notice"
            className="flex flex-wrap items-center gap-2"
          >
            {!loadedFromLegacyPlaintext && (
              <span className="text-[11px] font-medium">
                Legacy unencrypted key (<code>keepassxc_nimi_vault_v1</code>
                {legacyVaultRecoverable
                  ? `, ${legacyVaultRecoverable.entries.length} entries`
                  : ''}
                ) detected in <code>localStorage</code>.
              </span>
            )}

            {legacyVaultRecoverable && (
              <button
                type="button"
                data-testid="kp-export-legacy-btn"
                onClick={handleExportLegacyCopy}
                className="inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium transition hover:opacity-90"
                style={{
                  borderColor: 'var(--kp-border-strong)',
                  backgroundColor: 'var(--kp-surface)',
                }}
              >
                <Download className="h-3 w-3" />
                <span>Export Legacy Copy (.json)</span>
              </button>
            )}

            {!activePassphrase && loadedFromLegacyPlaintext && (
              <button
                type="button"
                data-testid="kp-migrate-legacy-btn"
                onClick={() => setLockModalOpen(true)}
                className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold text-white transition hover:opacity-95"
                style={{ backgroundColor: 'var(--kp-accent)' }}
              >
                <Lock className="h-3 w-3" />
                <span>Encrypt &amp; Migrate</span>
              </button>
            )}

            {!confirmRemoveLegacy ? (
              <button
                type="button"
                data-testid="kp-remove-legacy-btn"
                onClick={() => setConfirmRemoveLegacy(true)}
                className="inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium transition hover:opacity-90"
                style={{
                  borderColor: 'var(--kp-danger)',
                  backgroundColor: 'var(--kp-surface)',
                  color: 'var(--kp-danger)',
                }}
              >
                <Trash2 className="h-3 w-3" />
                <span>Remove Legacy Unencrypted Copy</span>
              </button>
            ) : (
              <div className="inline-flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-semibold" style={{ color: 'var(--kp-danger)' }}>
                  Delete unencrypted localStorage key?
                </span>
                <button
                  type="button"
                  data-testid="kp-confirm-remove-legacy-btn"
                  onClick={handleRemoveLegacyCopy}
                  className="rounded px-2 py-0.5 text-[11px] font-semibold text-white"
                  style={{ backgroundColor: 'var(--kp-danger)' }}
                >
                  Confirm Remove Legacy Copy
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmRemoveLegacy(false)}
                  className="rounded border px-2 py-0.5 text-[11px] font-medium"
                  style={{
                    borderColor: 'var(--kp-border-strong)',
                    backgroundColor: 'var(--kp-surface)',
                  }}
                >
                  Cancel
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Prominent error banner whenever encrypted persistence or lock storage fails */}
      {persistenceError && (
        <div
          role="alert"
          data-testid="kp-persistence-error"
          className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2 text-xs"
          style={{
            borderColor: 'var(--kp-danger)',
            backgroundColor: 'var(--kp-danger-soft)',
            color: 'var(--kp-danger)',
          }}
        >
          <div className="flex items-center gap-2 font-medium">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{persistenceError}</span>
          </div>
          <div className="flex items-center gap-2">
            {activePassphrase && (
              <button
                type="button"
                data-testid="kp-retry-save-btn"
                onClick={() => void handleRetryEncryptedSave()}
                className="inline-flex items-center gap-1 rounded border px-2.5 py-1 text-[11px] font-semibold"
                style={{
                  borderColor: 'var(--kp-danger)',
                  backgroundColor: 'var(--kp-surface)',
                  color: 'var(--kp-danger)',
                }}
              >
                <RefreshCw className="h-3 w-3" />
                <span>Retry Encrypted Save</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setPersistenceError(null)}
              aria-label="Dismiss storage error alert"
              className="rounded p-1 hover:opacity-80"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Top Desktop Vault Toolbar */}
      <header
        className="kp-surface flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5"
      >
        {/* Brand & Vault Identity */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2.5">
            <KeePassLogo size={28} />
            <div className="leading-tight">
              <div className="flex items-center gap-2">
                <span className="text-sm font-bold tracking-tight">KeePassXC</span>
                <span
                  className="hidden rounded-full border px-2 py-0.5 text-[10px] font-medium sm:inline-flex items-center gap-1"
                  style={{
                    borderColor: 'var(--kp-accent-border)',
                    backgroundColor: 'var(--kp-accent-soft)',
                    color: 'var(--kp-accent)',
                  }}
                >
                  <Database className="h-2.5 w-2.5" />
                  <span>{vault.name}</span>
                </span>
              </div>
              <div className="flex items-center gap-2.5 text-[11px]" style={{ color: 'var(--kp-text-subtle)' }}>
                <span>
                  <strong className="kp-mono" data-testid="kp-entry-count" style={{ color: 'var(--kp-text)' }}>
                    {vault.entries.length}
                  </strong>{' '}
                  entries
                </span>
                <span>·</span>
                <button
                  type="button"
                  onClick={() => setActiveTab('audit')}
                  className="inline-flex items-center gap-1 hover:underline"
                  title="Open Zero-Network Security Health Audit"
                >
                  <span>Health</span>
                  <strong className="kp-mono" data-testid="kp-health-score" style={{ color: scoreTone }}>
                    {healthReport.score}/100
                  </strong>
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <nav
          aria-label="Primary Vault Views"
          className="inline-flex rounded-lg border p-0.5 text-xs font-medium"
          style={{ borderColor: 'var(--kp-border)', backgroundColor: 'var(--kp-surface-muted)' }}
        >
          <button
            type="button"
            data-testid="kp-nav-vault"
            onClick={() => setActiveTab('vault')}
            className="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 transition"
            style={
              activeTab === 'vault'
                ? { backgroundColor: 'var(--kp-accent)', color: '#ffffff' }
                : { color: 'var(--kp-text-muted)' }
            }
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>Vault</span>
          </button>

          <button
            type="button"
            data-testid="kp-nav-generator"
            onClick={() => setActiveTab('generator')}
            className="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 transition"
            style={
              activeTab === 'generator'
                ? { backgroundColor: 'var(--kp-accent)', color: '#ffffff' }
                : { color: 'var(--kp-text-muted)' }
            }
          >
            <KeyRound className="h-3.5 w-3.5" />
            <span>Generator</span>
          </button>

          <button
            type="button"
            data-testid="kp-nav-audit"
            onClick={() => setActiveTab('audit')}
            className="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 transition"
            style={
              activeTab === 'audit'
                ? { backgroundColor: 'var(--kp-accent)', color: '#ffffff' }
                : { color: 'var(--kp-text-muted)' }
            }
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            <span>Security Audit</span>
            {issueCount > 0 && (
              <span
                className="kp-mono rounded-full px-1.5 py-0.2 text-[10px] font-bold"
                style={
                  activeTab === 'audit'
                    ? { backgroundColor: 'rgba(255,255,255,0.22)', color: '#ffffff' }
                    : { backgroundColor: 'var(--kp-warn-soft)', color: 'var(--kp-warn)' }
                }
              >
                {issueCount}
              </span>
            )}
          </button>
        </nav>

        {/* Right Toolbar Actions */}
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            data-testid="kp-new-entry-btn"
            onClick={() => setNewEntryOpen(true)}
            className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold text-white transition hover:opacity-95"
            style={{ backgroundColor: 'var(--kp-accent)' }}
          >
            <Plus className="h-3.5 w-3.5" />
            <span className="hidden md:inline">New Entry</span>
          </button>

          <button
            type="button"
            data-testid="kp-lock-btn"
            disabled={relocking}
            onClick={() => void handleQuickRelock()}
            className="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition hover:opacity-90 disabled:opacity-60"
            style={{ borderColor: 'var(--kp-border-strong)', backgroundColor: 'var(--kp-surface)' }}
            title="Encrypt vault with AES-256-GCM master passphrase and lock"
          >
            <Lock className="h-3.5 w-3.5" style={{ color: 'var(--kp-accent)' }} />
            <span className="hidden lg:inline">
              {relocking ? 'Locking...' : activePassphrase ? 'Lock Now' : 'Lock / Passphrase'}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setPortabilityOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition hover:opacity-90"
            style={{ borderColor: 'var(--kp-border-strong)', backgroundColor: 'var(--kp-surface)' }}
            title="Export or Import .kpxc.json, KeePass CSV, or JSON"
          >
            <Upload className="h-3.5 w-3.5" />
            <span className="hidden xl:inline">Import / Export</span>
          </button>

          <button
            type="button"
            data-testid="kp-open-ai-btn"
            onClick={() => setAdvisorOpen((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-semibold transition hover:opacity-90"
            style={{
              borderColor: 'var(--kp-accent-border)',
              backgroundColor: advisorOpen ? 'var(--kp-accent)' : 'var(--kp-accent-soft)',
              color: advisorOpen ? '#ffffff' : 'var(--kp-accent)',
            }}
            title="Open strictly local On-Device Security & Hygiene Coach"
          >
            <Sparkles className="h-3.5 w-3.5" />
            <span>Security Coach</span>
          </button>

          <button
            type="button"
            onClick={handleCycleTheme}
            aria-label={`Surface theme: ${theme}. Click to cycle theme.`}
            title={`Theme: ${theme}`}
            className="rounded-lg border p-1.5 transition hover:opacity-80"
            style={{ borderColor: 'var(--kp-border-strong)', backgroundColor: 'var(--kp-surface)' }}
          >
            {theme === 'light' ? (
              <Sun className="h-3.5 w-3.5" />
            ) : theme === 'dark' ? (
              <Moon className="h-3.5 w-3.5" />
            ) : (
              <SunMoon className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
      </header>

      {/* Main Content Area */}
      <main className="relative flex-1 overflow-hidden">
        {activeTab === 'vault' && (
          <div className="grid h-full grid-cols-1 md:grid-cols-[225px_300px_1fr] lg:grid-cols-[235px_340px_1fr]">
            {/* Pane 1: Groups Tree */}
            <aside
              className="kp-surface-muted kp-scrollbar hidden flex-col overflow-y-auto border-r p-3 md:flex"
              aria-label="Vault Groups"
            >
              <div className="mb-1.5 px-2 text-[10px] font-semibold uppercase tracking-wider" style={{ color: 'var(--kp-text-subtle)' }}>
                Smart Views
              </div>
              <div className="space-y-0.5 text-xs">
                {(
                  [
                    { id: 'all' as const, label: 'All Entries', count: vault.entries.length, icon: Database },
                    {
                      id: 'favorites' as const,
                      label: 'Favorites',
                      count: vault.entries.filter((e) => e.favorite).length,
                      icon: Star,
                    },
                    {
                      id: 'totp' as const,
                      label: 'Has 2FA / TOTP',
                      count: vault.entries.filter((e) => Boolean(e.totpSecret)).length,
                      icon: ShieldCheck,
                    },
                    {
                      id: 'issues' as const,
                      label: 'Audit Warnings',
                      count: issueCount,
                      icon: AlertTriangle,
                    },
                  ]
                ).map((item) => {
                  const Icon = item.icon;
                  const active = !selectedGroupId && smartFilter === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        setSelectedGroupId(null);
                        setSmartFilter(item.id);
                      }}
                      className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left transition"
                      style={
                        active
                          ? {
                              backgroundColor: 'var(--kp-accent-soft)',
                              color: 'var(--kp-accent)',
                              fontWeight: 600,
                            }
                          : { color: 'var(--kp-text-muted)' }
                      }
                    >
                      <span className="flex items-center gap-2 truncate">
                        <Icon className="h-3.5 w-3.5 shrink-0" />
                        <span className="truncate">{item.label}</span>
                      </span>
                      <span className="kp-mono text-[11px] opacity-80">{item.count}</span>
                    </button>
                  );
                })}
              </div>

              <div className="mt-5 mb-1.5 flex items-center justify-between px-2">
                <span className="text-[10px] font-semibold uppercase tracking-wider" style={{ color: 'var(--kp-text-subtle)' }}>
                  Groups
                </span>
                <button
                  type="button"
                  onClick={() => setAddingGroup((p) => !p)}
                  aria-label="Add group"
                  className="rounded p-0.5 transition hover:opacity-80"
                  style={{ color: 'var(--kp-accent)' }}
                >
                  <FolderPlus className="h-3.5 w-3.5" />
                </button>
              </div>

              {addingGroup && (
                <form onSubmit={handleAddGroup} className="mb-2 flex gap-1 px-1">
                  <input
                    type="text"
                    autoFocus
                    value={newGroupName}
                    onChange={(e) => setNewGroupName(e.target.value)}
                    placeholder="Group name..."
                    className="kp-input flex-1 px-2 py-1 text-xs"
                  />
                  <button
                    type="submit"
                    className="rounded-md px-2 py-1 text-xs font-semibold text-white"
                    style={{ backgroundColor: 'var(--kp-accent)' }}
                  >
                    Add
                  </button>
                </form>
              )}

              <div className="space-y-0.5 text-xs">
                {vault.groups.map((group) => {
                  const active = selectedGroupId === group.id;
                  const count = groupEntryCounts.get(group.id) ?? 0;
                  return (
                    <button
                      key={group.id}
                      type="button"
                      onClick={() => setSelectedGroupId(group.id)}
                      className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left transition"
                      style={
                        active
                          ? {
                              backgroundColor: 'var(--kp-accent-soft)',
                              color: 'var(--kp-accent)',
                              fontWeight: 600,
                            }
                          : { color: 'var(--kp-text-muted)' }
                      }
                    >
                      <span className="flex items-center gap-2 truncate">
                        {renderGroupIcon(group.icon)}
                        <span className="truncate">{group.name}</span>
                      </span>
                      <span className="kp-mono text-[11px] opacity-80">{count}</span>
                    </button>
                  );
                })}
              </div>
            </aside>

            {/* Pane 2: Entries List */}
            <section
              className="kp-surface flex flex-col overflow-hidden border-r"
              aria-label="Vault Entries"
            >
              <div className="border-b p-2.5" style={{ borderColor: 'var(--kp-border)' }}>
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
                    style={{ color: 'var(--kp-text-subtle)' }}
                  />
                  <input
                    type="search"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search title, username, URL, #tag..."
                    className="kp-input w-full py-1.5 pr-3 pl-8 text-xs"
                    aria-label="Search vault entries"
                  />
                </div>
              </div>

              <div className="kp-scrollbar flex-1 divide-y overflow-y-auto" style={{ borderColor: 'var(--kp-border)' }}>
                {filteredEntries.length === 0 ? (
                  <div className="p-6 text-center text-xs" style={{ color: 'var(--kp-text-subtle)' }}>
                    No matching entries in this view.
                  </div>
                ) : (
                  filteredEntries.map((entry) => {
                    const active = entry.id === selectedEntryId;
                    const rep = reportByEntryId.get(entry.id);
                    const hasHighRisk = rep?.issues.some(
                      (i) => i === 'weak-password' || i === 'reused-password',
                    );
                    const entropy =
                      entry.entryType !== 'note'
                        ? analyzePasswordEntropy(entry.password)
                        : null;

                    return (
                      <button
                        key={entry.id}
                        type="button"
                        onClick={() => setSelectedEntryId(entry.id)}
                        className="flex w-full flex-col gap-1 px-3.5 py-2.5 text-left transition"
                        style={
                          active
                            ? {
                                backgroundColor: 'var(--kp-accent-soft)',
                                borderLeft: '3px solid var(--kp-accent)',
                              }
                            : { borderLeft: '3px solid transparent' }
                        }
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-xs font-semibold">{entry.title}</span>
                          <div className="flex shrink-0 items-center gap-1">
                            {entry.totpSecret && (
                              <span
                                className="rounded px-1.5 py-0.2 text-[9px] font-bold uppercase"
                                style={{
                                  backgroundColor: 'var(--kp-accent-soft)',
                                  color: 'var(--kp-accent)',
                                }}
                              >
                                2FA
                              </span>
                            )}
                            {hasHighRisk && (
                              <span
                                className="h-2 w-2 rounded-full"
                                style={{ backgroundColor: 'var(--kp-danger)' }}
                                title="Weak or reused password"
                              />
                            )}
                            {entry.favorite && (
                              <Star className="h-3 w-3 text-amber-500" fill="#eab308" />
                            )}
                          </div>
                        </div>

                        <div className="flex items-center justify-between gap-2 text-[11px]" style={{ color: 'var(--kp-text-subtle)' }}>
                          <span className="kp-mono truncate">
                            {entry.username || formatHost(entry.url) || entry.entryType}
                          </span>
                          {entropy && (
                            <span className="kp-mono shrink-0 text-[10px]">
                              {Math.round(entropy.entropyBits)}b
                            </span>
                          )}
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </section>

            {/* Pane 3: Entry Inspector */}
            <section className="kp-surface overflow-hidden" aria-label="Entry Inspector">
              <EntryInspector
                entry={selectedEntry}
                groups={vault.groups}
                securityReport={selectedEntry ? (reportByEntryId.get(selectedEntry.id) ?? null) : null}
                onUpdateEntry={handleUpdateEntry}
                onDeleteEntry={handleDeleteEntry}
                onNotify={(msg) => showToast(msg, 'neutral')}
              />
            </section>
          </div>
        )}

        {activeTab === 'generator' && (
          <PasswordGeneratorView
            selectedEntry={selectedEntry}
            onApplyToSelectedEntry={handleApplyGeneratedPassword}
            onNotify={(msg) => showToast(msg, 'neutral')}
          />
        )}

        {activeTab === 'audit' && (
          <SecurityAuditView
            report={healthReport}
            onInspectEntry={(entryId) => {
              setSelectedEntryId(entryId);
              setSelectedGroupId(null);
              setSmartFilter('all');
              setActiveTab('vault');
            }}
            onOpenAdvisor={() => setAdvisorOpen(true)}
          />
        )}

        {/* On-Demand Local-Only Security Advisor Drawer */}
        <SecurityAdvisorDrawer
          open={advisorOpen}
          vault={vault}
          report={healthReport}
          onClose={() => setAdvisorOpen(false)}
          onSaveChecklistEntry={handleAddEntry}
          requireRuntimeFn={requireRuntimeFn}
        />
      </main>

      {/* Modals */}
      <LockPassphraseModal
        open={lockModalOpen}
        vault={vault}
        activePassphrase={activePassphrase}
        kdfIterations={kdfIterations ?? activeKdfIterations}
        onClose={() => setLockModalOpen(false)}
        onLocked={handleLockVault}
      />

      <PortabilityModal
        open={portabilityOpen}
        vault={vault}
        onClose={() => setPortabilityOpen(false)}
        onReplaceVault={(next, msg) => {
          setSelectedGroupId(null);
          setSmartFilter('all');
          setSelectedEntryId(next.entries[0]?.id ?? null);
          void commitVaultMutation(() => next, msg);
        }}
      />

      <NewEntryModal
        open={newEntryOpen}
        groups={vault.groups}
        defaultGroupId={selectedGroupId ?? vault.groups[0]?.id ?? 'general'}
        onClose={() => setNewEntryOpen(false)}
        onCreate={(entry) => {
          void handleAddEntry(entry);
        }}
      />

      {renderToast()}
    </div>
  );
};
export default App;
