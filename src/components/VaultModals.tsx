import React, { useRef, useState } from 'react';
import {
  Download,
  FileJson,
  FileSpreadsheet,
  KeyRound,
  Lock,
  Plus,
  ShieldCheck,
  Upload,
  Wand2,
  X,
} from 'lucide-react';
import {
  DEFAULT_PBKDF2_ITERATIONS,
  encryptVault,
} from '@/core/crypto';
import {
  exportVaultToEncryptedKpxcJson,
  exportVaultToKeePassCsv,
  exportVaultToPlainJson,
  importEncryptedKpxcJson,
  importVaultFromKeePassCsv,
  parsePlainJsonVault,
} from '@/core/portability';
import {
  analyzePasswordEntropy,
  DEFAULT_PASSWORD_OPTIONS,
  generatePassword,
} from '@/core/security';
import type {
  EncryptedVaultEnvelope,
  EntryType,
  VaultDatabase,
  VaultEntry,
  VaultGroup,
} from '@/core/types';

export function triggerDownload(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ---------- 1. Lock / Set Master Passphrase Modal ---------- */

interface LockPassphraseModalProps {
  readonly open: boolean;
  readonly vault: VaultDatabase;
  readonly activePassphrase: string | null;
  readonly kdfIterations?: number;
  readonly onClose: () => void;
  readonly onLocked: (envelope: EncryptedVaultEnvelope) => void | Promise<void>;
}

export const LockPassphraseModal: React.FC<LockPassphraseModalProps> = ({
  open,
  vault,
  activePassphrase,
  kdfIterations,
  onClose,
  onLocked,
}) => {
  const [passphrase, setPassphrase] = useState(activePassphrase ?? '');
  const [confirmPassphrase, setConfirmPassphrase] = useState(activePassphrase ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const strength = analyzePasswordEntropy(passphrase);

  const handleLock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (passphrase.length < 6) {
      setError('Use a master passphrase of at least 6 characters.');
      return;
    }
    if (passphrase !== confirmPassphrase) {
      setError('Passphrase confirmation does not match.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const envelope = await encryptVault(vault, passphrase, {
        iterations: kdfIterations ?? DEFAULT_PBKDF2_ITERATIONS,
      });
      await onLocked(envelope);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Encryption or storage persistence failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
      <div className="kp-surface w-full max-w-md rounded-2xl border p-6 shadow-2xl" role="dialog" aria-label="Lock Vault with Master Passphrase">
        <div className="flex items-center justify-between">
          <h2 className="flex items-center gap-2 text-sm font-semibold">
            <Lock className="h-4 w-4" style={{ color: 'var(--kp-accent)' }} />
            <span>Lock Vault with AES-256-GCM Master Passphrase</span>
          </h2>
          <button type="button" onClick={onClose} className="rounded p-1">
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mt-2 text-xs leading-relaxed" style={{ color: 'var(--kp-text-muted)' }}>
          Encrypts your entire vault locally with <strong>AES-256-GCM</strong> and{' '}
          <strong>PBKDF2-SHA256</strong> ({DEFAULT_PBKDF2_ITERATIONS.toLocaleString()} iterations),
          stores only the ciphertext envelope in <code>localStorage</code> (never plaintext), and
          locks the workspace.
        </p>

        <form onSubmit={(e) => void handleLock(e)} className="mt-4 space-y-3 text-xs">
          <div>
            <label className="mb-1 block font-medium" htmlFor="kp-set-master-pass">
              Master Passphrase
            </label>
            <input
              id="kp-set-master-pass"
              type="password"
              required
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Enter strong master passphrase"
              className="kp-input kp-mono w-full px-3 py-2 text-xs"
            />
            {passphrase && (
              <div className="mt-1 text-[11px]" style={{ color: 'var(--kp-text-subtle)' }}>
                Entropy: <strong className="kp-mono">{strength.entropyBits} bits</strong> ({strength.strength})
              </div>
            )}
          </div>

          <div>
            <label className="mb-1 block font-medium" htmlFor="kp-confirm-master-pass">
              Confirm Master Passphrase
            </label>
            <input
              id="kp-confirm-master-pass"
              type="password"
              required
              value={confirmPassphrase}
              onChange={(e) => setConfirmPassphrase(e.target.value)}
              placeholder="Repeat master passphrase"
              className="kp-input kp-mono w-full px-3 py-2 text-xs"
            />
          </div>

          {error && (
            <div
              role="alert"
              data-testid="kp-lock-modal-error"
              className="rounded-lg border px-3 py-2 text-xs"
              style={{
                borderColor: 'var(--kp-danger)',
                backgroundColor: 'var(--kp-danger-soft)',
                color: 'var(--kp-danger)',
              }}
            >
              {error}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border px-3.5 py-2 text-xs font-medium"
              style={{ borderColor: 'var(--kp-border-strong)' }}
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              data-testid="kp-confirm-lock-btn"
              className="inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold text-white disabled:opacity-60"
              style={{ backgroundColor: 'var(--kp-accent)' }}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>{busy ? 'Encrypting...' : 'Encrypt & Lock Vault'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

/* ---------- 2. Import / Export Portability Modal ---------- */

interface PortabilityModalProps {
  readonly open: boolean;
  readonly vault: VaultDatabase;
  readonly onClose: () => void;
  readonly onReplaceVault: (next: VaultDatabase, message: string) => void;
}

export const PortabilityModal: React.FC<PortabilityModalProps> = ({
  open,
  vault,
  onClose,
  onReplaceVault,
}) => {
  const [exportPass, setExportPass] = useState('');
  const [importPass, setImportPass] = useState('');
  const [pendingEncryptedJson, setPendingEncryptedJson] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  if (!open) return null;

  const handleExportEncrypted = async () => {
    if (exportPass.length < 4) {
      setError('Enter an encryption passphrase (at least 4 characters) to export .kpxc.json.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const json = await exportVaultToEncryptedKpxcJson(vault, exportPass);
      const slug = vault.name.toLowerCase().replace(/[^a-z0-9]+/gu, '-');
      triggerDownload(`${slug}.kpxc.json`, json, 'application/json');
      setStatus('Exported AES-256-GCM encrypted .kpxc.json vault.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Encrypted export failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleExportCsv = () => {
    const csv = exportVaultToKeePassCsv(vault);
    const slug = vault.name.toLowerCase().replace(/[^a-z0-9]+/gu, '-');
    triggerDownload(`${slug}.csv`, csv, 'text/csv;charset=utf-8');
    setStatus('Exported KeePassXC-compatible RFC 4180 CSV.');
  };

  const handleExportJson = () => {
    const json = exportVaultToPlainJson(vault);
    const slug = vault.name.toLowerCase().replace(/[^a-z0-9]+/gu, '-');
    triggerDownload(`${slug}.vault.json`, json, 'application/json');
    setStatus('Exported unencrypted JSON backup.');
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    setStatus(null);
    setPendingEncryptedJson(null);

    try {
      const text = await file.text();
      if (file.name.toLowerCase().endsWith('.csv')) {
        const res = importVaultFromKeePassCsv(text, vault);
        onReplaceVault(res.vault, `Imported ${res.importedCount} entries from KeePass CSV.`);
        onClose();
        return;
      }

      const trimmed = text.trim();
      if (trimmed.includes('"keepassxc-nimi-v1"')) {
        setPendingEncryptedJson(trimmed);
        setStatus(`Loaded encrypted archive "${file.name}". Enter its passphrase to decrypt.`);
        return;
      }

      const parsed = parsePlainJsonVault(trimmed);
      onReplaceVault(parsed, `Loaded ${parsed.entries.length} entries from JSON backup.`);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to import vault file.');
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleDecryptImported = async () => {
    if (!pendingEncryptedJson || !importPass) return;
    setBusy(true);
    setError(null);
    try {
      const { vault: decrypted } = await importEncryptedKpxcJson(
        pendingEncryptedJson,
        importPass,
      );
      onReplaceVault(
        decrypted,
        `Decrypted & imported "${decrypted.name}" (${decrypted.entries.length} entries).`,
      );
      setPendingEncryptedJson(null);
      setImportPass('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to decrypt .kpxc.json archive.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
      <div className="kp-surface w-full max-w-lg rounded-2xl border p-6 shadow-2xl" role="dialog" aria-label="Import and Export Vault">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold">Vault Import &amp; Export (Local Files Only)</h2>
          <button type="button" onClick={onClose} className="rounded p-1">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 space-y-4 text-xs">
          {/* Encrypted .kpxc.json export */}
          <div className="kp-surface-muted rounded-xl border p-4">
            <div className="flex items-center gap-2 font-semibold">
              <Lock className="h-4 w-4" style={{ color: 'var(--kp-accent)' }} />
              <span>Export Encrypted Vault (.kpxc.json · AES-256-GCM)</span>
            </div>
            <p className="mt-1 text-[11px]" style={{ color: 'var(--kp-text-muted)' }}>
              Recommended portable backup encrypted with PBKDF2-SHA256 (210,000 iterations) + AES-256-GCM.
            </p>
            <div className="mt-3 flex gap-2">
              <input
                type="password"
                value={exportPass}
                onChange={(e) => setExportPass(e.target.value)}
                placeholder="Passphrase for .kpxc.json export"
                className="kp-input kp-mono flex-1 px-3 py-2 text-xs"
              />
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleExportEncrypted()}
                className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold text-white disabled:opacity-60"
                style={{ backgroundColor: 'var(--kp-accent)' }}
              >
                <Download className="h-3.5 w-3.5" />
                <span>Export .kpxc.json</span>
              </button>
            </div>
          </div>

          {/* KeePass CSV & JSON exports */}
          <div className="grid grid-cols-2 gap-2.5">
            <button
              type="button"
              onClick={handleExportCsv}
              className="kp-surface-muted flex items-center justify-center gap-2 rounded-xl border px-3 py-3 font-medium transition hover:opacity-85"
            >
              <FileSpreadsheet className="h-4 w-4" style={{ color: 'var(--kp-accent)' }} />
              <span>Export KeePass CSV</span>
            </button>
            <button
              type="button"
              onClick={handleExportJson}
              className="kp-surface-muted flex items-center justify-center gap-2 rounded-xl border px-3 py-3 font-medium transition hover:opacity-85"
            >
              <FileJson className="h-4 w-4" style={{ color: 'var(--kp-accent)' }} />
              <span>Export Plain JSON</span>
            </button>
          </div>

          {/* Import */}
          <div className="kp-surface-muted rounded-xl border p-4">
            <div className="flex items-center justify-between">
              <span className="font-semibold">Import .kpxc.json, KeePass CSV, or JSON</span>
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,.kpxc.json,.csv"
                onChange={(e) => void handleFileChange(e)}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-medium"
                style={{ borderColor: 'var(--kp-border-strong)', backgroundColor: 'var(--kp-surface)' }}
              >
                <Upload className="h-3.5 w-3.5" />
                <span>Choose File</span>
              </button>
            </div>

            {pendingEncryptedJson && (
              <div className="mt-3 flex gap-2">
                <input
                  type="password"
                  value={importPass}
                  onChange={(e) => setImportPass(e.target.value)}
                  placeholder="Enter passphrase to decrypt .kpxc.json"
                  className="kp-input kp-mono flex-1 px-3 py-2 text-xs"
                />
                <button
                  type="button"
                  disabled={busy || !importPass}
                  onClick={() => void handleDecryptImported()}
                  className="rounded-lg px-3.5 py-2 font-semibold text-white disabled:opacity-60"
                  style={{ backgroundColor: 'var(--kp-accent)' }}
                >
                  Decrypt &amp; Open
                </button>
              </div>
            )}
          </div>

          {status && (
            <div
              className="rounded-lg border px-3 py-2 text-xs"
              style={{
                borderColor: 'var(--kp-accent-border)',
                backgroundColor: 'var(--kp-accent-soft)',
                color: 'var(--kp-accent)',
              }}
            >
              {status}
            </div>
          )}

          {error && (
            <div
              className="rounded-lg border px-3 py-2 text-xs"
              style={{
                borderColor: 'var(--kp-danger)',
                backgroundColor: 'var(--kp-danger-soft)',
                color: 'var(--kp-danger)',
              }}
            >
              {error}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

/* ---------- 3. New Entry Modal ---------- */

interface NewEntryModalProps {
  readonly open: boolean;
  readonly groups: readonly VaultGroup[];
  readonly defaultGroupId: string;
  readonly onClose: () => void;
  readonly onCreate: (entry: VaultEntry) => void;
}

export const NewEntryModal: React.FC<NewEntryModalProps> = ({
  open,
  groups,
  defaultGroupId,
  onClose,
  onCreate,
}) => {
  const [title, setTitle] = useState('');
  const [groupId, setGroupId] = useState(defaultGroupId);
  const [entryType, setEntryType] = useState<EntryType>('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState(() => generatePassword(DEFAULT_PASSWORD_OPTIONS));
  const [url, setUrl] = useState('');
  const [totpSecret, setTotpSecret] = useState('');
  const [notes, setNotes] = useState('');

  if (!open) return null;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanTitle = title.trim();
    if (!cleanTitle) return;
    const nowIso = new Date().toISOString();
    onCreate({
      id: `entry-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      groupId: groups.some((g) => g.id === groupId) ? groupId : (groups[0]?.id ?? 'general'),
      title: cleanTitle,
      username: username.trim(),
      password: entryType === 'note' ? '' : password,
      url: url.trim(),
      notes: notes.trim(),
      ...(totpSecret.trim() ? { totpSecret: totpSecret.trim() } : {}),
      tags: [],
      favorite: false,
      entryType,
      createdAt: nowIso,
      updatedAt: nowIso,
      passwordChangedAt: nowIso,
    });
    setTitle('');
    setUsername('');
    setPassword(generatePassword(DEFAULT_PASSWORD_OPTIONS));
    setUrl('');
    setTotpSecret('');
    setNotes('');
    onClose();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
      <div className="kp-surface w-full max-w-lg rounded-2xl border p-6 shadow-2xl" role="dialog" aria-label="New Vault Entry">
        <div className="flex items-center justify-between">
          <h2 className="flex items-center gap-2 text-sm font-semibold">
            <KeyRound className="h-4 w-4" style={{ color: 'var(--kp-accent)' }} />
            <span>Add New Vault Entry</span>
          </h2>
          <button type="button" onClick={onClose} className="rounded p-1">
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-3 text-xs">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-new-title">
                Title
              </label>
              <input
                id="kp-new-title"
                type="text"
                required
                autoFocus
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g., Forgejo Git Server"
                className="kp-input w-full px-3 py-2 text-xs"
              />
            </div>

            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-new-group">
                Group
              </label>
              <select
                id="kp-new-group"
                value={groupId}
                onChange={(e) => setGroupId(e.target.value)}
                className="kp-input w-full px-3 py-2 text-xs"
              >
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-new-user">
                Username
              </label>
              <input
                id="kp-new-user"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="kp-input w-full px-3 py-2 text-xs"
              />
            </div>

            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-new-type">
                Entry Type
              </label>
              <select
                id="kp-new-type"
                value={entryType}
                onChange={(e) => setEntryType(e.target.value as EntryType)}
                className="kp-input w-full px-3 py-2 text-xs"
              >
                <option value="login">Login</option>
                <option value="banking">Banking</option>
                <option value="ssh">SSH / API Key</option>
                <option value="passkey">Passkey</option>
                <option value="note">Secure Note</option>
              </select>
            </div>
          </div>

          {entryType !== 'note' && (
            <div>
              <div className="mb-1 flex items-center justify-between">
                <label className="font-medium" htmlFor="kp-new-pass">
                  Password (pre-generated with CSPRNG)
                </label>
                <button
                  type="button"
                  onClick={() => setPassword(generatePassword(DEFAULT_PASSWORD_OPTIONS))}
                  className="inline-flex items-center gap-1 text-[11px] font-semibold"
                  style={{ color: 'var(--kp-accent)' }}
                >
                  <Wand2 className="h-3 w-3" />
                  <span>Regenerate</span>
                </button>
              </div>
              <input
                id="kp-new-pass"
                type="text"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="kp-input kp-mono w-full px-3 py-2 text-xs"
              />
            </div>
          )}

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-new-url">
                URL
              </label>
              <input
                id="kp-new-url"
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://"
                className="kp-input w-full px-3 py-2 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-new-totp">
                TOTP Secret (Base32)
              </label>
              <input
                id="kp-new-totp"
                type="text"
                value={totpSecret}
                onChange={(e) => setTotpSecret(e.target.value)}
                placeholder="Optional Base32 key"
                className="kp-input kp-mono w-full px-3 py-2 text-xs"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block font-medium" htmlFor="kp-new-notes">
              Notes
            </label>
            <textarea
              id="kp-new-notes"
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              className="kp-input w-full px-3 py-2 text-xs"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border px-3.5 py-2 text-xs font-medium"
              style={{ borderColor: 'var(--kp-border-strong)' }}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold text-white"
              style={{ backgroundColor: 'var(--kp-accent)' }}
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Save Entry</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
