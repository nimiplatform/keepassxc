import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Code2,
  Database,
  Folder,
  FolderPlus,
  KeyRound,
  Landmark,
  Lock,
  Mail,
  Moon,
  Plus,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Star,
  Sun,
  SunMoon,
  Terminal,
  Upload,
} from 'lucide-react';
import { encryptVault } from '@/core/crypto';
import { createDemoVault } from '@/core/seed';
import { analyzePasswordEntropy, auditVaultHealth } from '@/core/security';
import {
  clearLockedEnvelope,
  loadPersistedVaultState,
  loadThemePreference,
  purgeLegacyPlaintextVault,
  saveLockedEnvelope,
  saveThemePreference,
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
} from './components/VaultModals';

type ActiveTab = 'vault' | 'generator' | 'audit';
type SmartFilter = 'all' | 'favorites' | 'totp' | 'issues';

export interface AppProps {
  readonly initialVault?: VaultDatabase;
  readonly initialLockedEnvelope?: EncryptedVaultEnvelope | null;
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
  requireRuntimeFn,
  shell,
}) => {
  const bootstrap = useMemo(() => {
    if (initialVault !== undefined || initialLockedEnvelope !== undefined) {
      return {
        vault: initialVault ?? null,
        lockedEnvelope: initialLockedEnvelope ?? null,
      };
    }
    return loadPersistedVaultState();
  }, [initialVault, initialLockedEnvelope]);

  const [vault, setVault] = useState<VaultDatabase | null>(bootstrap.vault);
  const [lockedEnvelope, setLockedEnvelope] = useState<EncryptedVaultEnvelope | null>(
    bootstrap.lockedEnvelope,
  );
  const [activePassphrase, setActivePassphrase] = useState<string | null>(null);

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
  const [toast, setToast] = useState<string | null>(null);

  const vaultStateRef = useRef<{
    vault: VaultDatabase | null;
    lockedEnvelope: EncryptedVaultEnvelope | null;
  }>({ vault, lockedEnvelope });
  vaultStateRef.current = { vault, lockedEnvelope };

  const toastTimerRef = useRef<number | null>(null);
  const showToast = (message: string) => {
    setToast(message);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, 2800);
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

  // Persist ONLY AES-256-GCM encrypted envelopes when a master passphrase is active.
  // Never write plaintext vault secrets to browser storage; purge any legacy plaintext key.
  useEffect(() => {
    purgeLegacyPlaintextVault();
    if (!vault || !activePassphrase) return undefined;
    let active = true;
    void encryptVault(vault, activePassphrase).then((env) => {
      if (active) {
        saveLockedEnvelope(env);
      }
    });
    return () => {
      active = false;
    };
  }, [vault, activePassphrase]);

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

  const handleUpdateEntry = (updated: VaultEntry) => {
    setVault((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        updatedAt: new Date().toISOString(),
        entries: prev.entries.map((e) => (e.id === updated.id ? updated : e)),
      };
    });
  };

  const handleDeleteEntry = (entryId: string) => {
    setVault((prev) => {
      if (!prev) return prev;
      const remaining = prev.entries.filter((e) => e.id !== entryId);
      setSelectedEntryId((curr) =>
        curr === entryId ? (remaining[0]?.id ?? null) : curr,
      );
      return {
        ...prev,
        updatedAt: new Date().toISOString(),
        entries: remaining,
      };
    });
    showToast('Entry removed from local vault.');
  };

  const handleAddEntry = (entry: VaultEntry) => {
    setVault((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        updatedAt: new Date().toISOString(),
        entries: [entry, ...prev.entries],
      };
    });
    setSelectedGroupId(null);
    setSmartFilter('all');
    setSelectedEntryId(entry.id);
    setActiveTab('vault');
    showToast(`Added "${entry.title}" to vault.`);
  };

  const handleAddGroup = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = newGroupName.trim();
    if (!clean || !vault) return;
    const id = `grp-${clean.toLowerCase().replace(/[^a-z0-9]+/gu, '-')}-${Date.now().toString(36).slice(-4)}`;
    const nextGroup: VaultGroup = {
      id,
      name: clean,
      icon: 'folder',
      description: `Custom group (${clean})`,
    };
    setVault({
      ...vault,
      updatedAt: new Date().toISOString(),
      groups: [...vault.groups, nextGroup],
    });
    setNewGroupName('');
    setAddingGroup(false);
    setSelectedGroupId(id);
    showToast(`Created group "${clean}".`);
  };

  const handleApplyGeneratedPassword = (generated: string) => {
    if (!selectedEntry) return;
    const nowIso = new Date().toISOString();
    handleUpdateEntry({
      ...selectedEntry,
      password: generated,
      updatedAt: nowIso,
      passwordChangedAt: nowIso,
    });
    setActiveTab('vault');
    showToast(`Applied new strong password to "${selectedEntry.title}".`);
  };

  const handleLockVault = (envelope: EncryptedVaultEnvelope) => {
    saveLockedEnvelope(envelope);
    setLockedEnvelope(envelope);
    setVault(null);
    setActivePassphrase(null);
    setAdvisorOpen(false);
    setLockModalOpen(false);
    showToast('Vault encrypted (AES-256-GCM) and locked.');
  };

  const handleQuickRelock = async () => {
    if (!vault) return;
    if (activePassphrase) {
      const env = await encryptVault(vault, activePassphrase);
      handleLockVault(env);
    } else {
      setLockModalOpen(true);
    }
  };

  const handleUnlockVault = (decrypted: VaultDatabase, passphrase: string) => {
    setVault(decrypted);
    setActivePassphrase(passphrase);
    setLockedEnvelope(null);
    setSelectedEntryId(decrypted.entries[0]?.id ?? null);
    showToast(`Unlocked "${decrypted.name}".`);
  };

  const handleResetToDemo = () => {
    clearLockedEnvelope();
    const demo = createDemoVault();
    setLockedEnvelope(null);
    setActivePassphrase(null);
    setVault(demo);
    setSelectedGroupId(null);
    setSmartFilter('all');
    setSelectedEntryId(demo.entries[0]?.id ?? null);
    showToast('Restored ephemeral in-memory demo vault (not written to disk).');
  };

  const handleCycleTheme = () => {
    setTheme((prev) =>
      prev === 'auto' ? 'dark' : prev === 'dark' ? 'light' : 'auto',
    );
  };

  // Locked screen when encrypted envelope is active and vault is closed
  if (!vault && lockedEnvelope) {
    return (
      <div className="h-full w-full">
        <LockScreen
          envelope={lockedEnvelope}
          onUnlock={handleUnlockVault}
          onResetToDemo={handleResetToDemo}
        />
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
              : 'Unencrypted sessions stay in memory only and are never written to localStorage. Set a master passphrase to save encrypted.'}
          </span>
        </div>
      </div>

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
            onClick={() => setNewEntryOpen(true)}
            className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold text-white transition hover:opacity-95"
            style={{ backgroundColor: 'var(--kp-accent)' }}
          >
            <Plus className="h-3.5 w-3.5" />
            <span className="hidden md:inline">New Entry</span>
          </button>

          <button
            type="button"
            onClick={() => void handleQuickRelock()}
            className="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition hover:opacity-90"
            style={{ borderColor: 'var(--kp-border-strong)', backgroundColor: 'var(--kp-surface)' }}
            title="Encrypt vault with AES-256-GCM master passphrase and lock"
          >
            <Lock className="h-3.5 w-3.5" style={{ color: 'var(--kp-accent)' }} />
            <span className="hidden lg:inline">
              {activePassphrase ? 'Lock Now' : 'Lock / Passphrase'}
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
                onNotify={showToast}
              />
            </section>
          </div>
        )}

        {activeTab === 'generator' && (
          <PasswordGeneratorView
            selectedEntry={selectedEntry}
            onApplyToSelectedEntry={handleApplyGeneratedPassword}
            onNotify={showToast}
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
        onClose={() => setLockModalOpen(false)}
        onLocked={handleLockVault}
      />

      <PortabilityModal
        open={portabilityOpen}
        vault={vault}
        onClose={() => setPortabilityOpen(false)}
        onReplaceVault={(next, msg) => {
          setVault(next);
          setSelectedGroupId(null);
          setSmartFilter('all');
          setSelectedEntryId(next.entries[0]?.id ?? null);
          showToast(msg);
        }}
      />

      <NewEntryModal
        open={newEntryOpen}
        groups={vault.groups}
        defaultGroupId={selectedGroupId ?? vault.groups[0]?.id ?? 'general'}
        onClose={() => setNewEntryOpen(false)}
        onCreate={handleAddEntry}
      />

      {/* Ephemeral Toast Notification */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-4 left-1/2 z-50 -translate-x-1/2 rounded-lg border px-4 py-2 text-xs font-medium shadow-lg"
          style={{
            backgroundColor: 'var(--kp-surface)',
            borderColor: 'var(--kp-accent-border)',
            color: 'var(--kp-text)',
          }}
        >
          {toast}
        </div>
      )}
    </div>
  );
};
export default App;
