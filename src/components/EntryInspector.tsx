import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  Clock,
  Copy,
  Edit3,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  Save,
  ShieldAlert,
  ShieldCheck,
  Star,
  Tag,
  Trash2,
  Wand2,
  X,
} from 'lucide-react';
import {
  analyzePasswordEntropy,
  DEFAULT_PASSWORD_OPTIONS,
  generatePassword,
} from '@/core/security';
import type {
  EntrySecurityReport,
  EntryType,
  VaultEntry,
  VaultGroup,
} from '@/core/types';
import { TotpCard } from './TotpCard';

interface EntryInspectorProps {
  readonly entry: VaultEntry | null;
  readonly groups: readonly VaultGroup[];
  readonly securityReport: EntrySecurityReport | null;
  readonly onUpdateEntry: (updated: VaultEntry, successMessage?: string) => void;
  readonly onDeleteEntry: (entryId: string) => void;
  readonly onNotify: (message: string) => void;
}

export const EntryInspector: React.FC<EntryInspectorProps> = ({
  entry,
  groups,
  securityReport,
  onUpdateEntry,
  onDeleteEntry,
  onNotify,
}) => {
  const [editing, setEditing] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  // Draft fields when editing
  const [title, setTitle] = useState('');
  const [groupId, setGroupId] = useState('general');
  const [entryType, setEntryType] = useState<EntryType>('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [url, setUrl] = useState('');
  const [totpSecret, setTotpSecret] = useState('');
  const [tagsText, setTagsText] = useState('');
  const [notes, setNotes] = useState('');

  useEffect(() => {
    setEditing(false);
    setShowPassword(false);
    setConfirmDelete(false);
    if (entry) {
      setTitle(entry.title);
      setGroupId(entry.groupId);
      setEntryType(entry.entryType);
      setUsername(entry.username);
      setPassword(entry.password);
      setUrl(entry.url);
      setTotpSecret(entry.totpSecret ?? '');
      setTagsText(entry.tags.join(', '));
      setNotes(entry.notes);
    }
  }, [entry]);

  const activePassword = editing ? password : (entry?.password ?? '');
  const metrics = useMemo(
    () => analyzePasswordEntropy(activePassword),
    [activePassword],
  );

  if (!entry) {
    return (
      <div className="flex h-full flex-col items-center justify-center p-8 text-center">
        <KeyRound className="h-10 w-10 opacity-30" />
        <p className="mt-3 text-sm font-medium" style={{ color: 'var(--kp-text-muted)' }}>
          Select a credential entry to inspect
        </p>
        <p className="mt-1 max-w-xs text-xs" style={{ color: 'var(--kp-text-subtle)' }}>
          View masked passwords, live RFC 6238 TOTP codes, entropy metrics, or edit fields
          locally in your vault.
        </p>
      </div>
    );
  }

  const groupName = groups.find((g) => g.id === entry.groupId)?.name ?? 'General';

  const copyToClipboard = async (field: string, text: string) => {
    try {
      await navigator.clipboard?.writeText(text);
    } catch {
      // Ignore restricted clipboard environments
    }
    setCopiedField(field);
    onNotify(`${field} copied to clipboard.`);
    window.setTimeout(() => setCopiedField(null), 1800);
  };

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanTitle = title.trim();
    if (!cleanTitle) return;
    const nowIso = new Date().toISOString();
    const passwordChanged = password !== entry.password;
    const tags = tagsText
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);

    setEditing(false);
    onUpdateEntry(
      {
        ...entry,
        title: cleanTitle,
        groupId,
        entryType,
        username: username.trim(),
        password,
        url: url.trim(),
        totpSecret: totpSecret.trim() || undefined,
        tags,
        notes,
        updatedAt: nowIso,
        passwordChangedAt: passwordChanged ? nowIso : entry.passwordChangedAt,
      },
      `Updated "${cleanTitle}".`,
    );
  };

  const handleQuickRotate = () => {
    const fresh = generatePassword(DEFAULT_PASSWORD_OPTIONS);
    if (editing) {
      setPassword(fresh);
      setShowPassword(true);
    } else {
      const nowIso = new Date().toISOString();
      setShowPassword(true);
      onUpdateEntry(
        {
          ...entry,
          password: fresh,
          updatedAt: nowIso,
          passwordChangedAt: nowIso,
        },
        `Rotated password for "${entry.title}" with 22-char CSPRNG secret.`,
      );
    }
  };

  const handleToggleFavorite = () => {
    onUpdateEntry({
      ...entry,
      favorite: !entry.favorite,
      updatedAt: new Date().toISOString(),
    });
  };

  const strengthColor =
    metrics.strength === 'excellent' || metrics.strength === 'strong'
      ? 'var(--kp-accent)'
      : metrics.strength === 'fair'
        ? 'var(--kp-warn)'
        : 'var(--kp-danger)';

  return (
    <div className="kp-scrollbar flex h-full flex-col overflow-y-auto p-5">
      {/* Header */}
      <div className="flex items-start justify-between gap-3 border-b pb-4" style={{ borderColor: 'var(--kp-border)' }}>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <h2 className="truncate text-base font-semibold" data-testid="kp-inspector-title">
              {entry.title}
            </h2>
            <button
              type="button"
              onClick={handleToggleFavorite}
              aria-label={entry.favorite ? 'Remove from favorites' : 'Add to favorites'}
              className="rounded p-1 transition hover:opacity-80"
              style={{ color: entry.favorite ? '#eab308' : 'var(--kp-text-subtle)' }}
            >
              <Star className="h-4 w-4" fill={entry.favorite ? '#eab308' : 'none'} />
            </button>
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px]" style={{ color: 'var(--kp-text-muted)' }}>
            <span
              className="rounded px-2 py-0.5 font-medium"
              style={{ backgroundColor: 'var(--kp-surface-elevated)' }}
            >
              {groupName}
            </span>
            <span className="uppercase tracking-wide" style={{ color: 'var(--kp-text-subtle)' }}>
              {entry.entryType}
            </span>
            <span className="inline-flex items-center gap-1" style={{ color: 'var(--kp-text-subtle)' }}>
              <Clock className="h-3 w-3" />
              Updated {entry.updatedAt.slice(0, 10)}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          {!editing ? (
            <>
              <button
                type="button"
                onClick={() => setEditing(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition hover:opacity-90"
                style={{ borderColor: 'var(--kp-border-strong)', backgroundColor: 'var(--kp-surface)' }}
              >
                <Edit3 className="h-3.5 w-3.5" />
                <span>Edit</span>
              </button>
              {!confirmDelete ? (
                <button
                  type="button"
                  onClick={() => setConfirmDelete(true)}
                  aria-label="Delete entry"
                  className="rounded-lg border p-1.5 transition hover:opacity-85"
                  style={{ borderColor: 'var(--kp-border-strong)', color: 'var(--kp-danger)' }}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              ) : (
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => onDeleteEntry(entry.id)}
                    className="rounded-lg px-2.5 py-1.5 text-xs font-semibold text-white"
                    style={{ backgroundColor: 'var(--kp-danger)' }}
                  >
                    Confirm Delete
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmDelete(false)}
                    className="rounded-lg border p-1.5"
                    style={{ borderColor: 'var(--kp-border-strong)' }}
                    aria-label="Cancel delete"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              )}
            </>
          ) : (
            <button
              type="button"
              onClick={() => setEditing(false)}
              className="inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-xs font-medium"
              style={{ borderColor: 'var(--kp-border-strong)' }}
            >
              <X className="h-3.5 w-3.5" />
              <span>Cancel</span>
            </button>
          )}
        </div>
      </div>

      {/* Security Warnings Banner (when present) */}
      {!editing && securityReport && securityReport.issues.length > 0 && (
        <div
          className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3.5 py-2.5 text-xs"
          style={{
            borderColor: securityReport.issues.some(
              (i) => i === 'weak-password' || i === 'reused-password',
            )
              ? 'var(--kp-danger)'
              : 'var(--kp-warn)',
            backgroundColor: securityReport.issues.some(
              (i) => i === 'weak-password' || i === 'reused-password',
            )
              ? 'var(--kp-danger-soft)'
              : 'var(--kp-warn-soft)',
          }}
        >
          <div className="flex items-center gap-2">
            <ShieldAlert
              className="h-4 w-4 shrink-0"
              style={{
                color: securityReport.issues.some(
                  (i) => i === 'weak-password' || i === 'reused-password',
                )
                  ? 'var(--kp-danger)'
                  : 'var(--kp-warn)',
              }}
            />
            <span>
              Audit flags:{' '}
              <strong>
                {securityReport.issues
                  .map((i) =>
                    i === 'weak-password'
                      ? `Weak (${securityReport.entropyBits} bits)`
                      : i === 'reused-password'
                        ? `Reused across ${securityReport.reuseCount} entries`
                        : i === 'missing-totp'
                          ? 'No 2FA/TOTP'
                          : `Stale (${securityReport.ageDays}d old)`,
                  )
                  .join(' · ')}
              </strong>
            </span>
          </div>
          {entry.entryType !== 'note' && (
            <button
              type="button"
              onClick={handleQuickRotate}
              className="inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-semibold text-white"
              style={{ backgroundColor: 'var(--kp-accent)' }}
            >
              <Wand2 className="h-3 w-3" />
              <span>Rotate Password Now</span>
            </button>
          )}
        </div>
      )}

      {/* Body: Edit Form vs Read Inspector */}
      {editing ? (
        <form onSubmit={handleSave} className="mt-4 space-y-3.5 text-xs">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-edit-title">
                Title
              </label>
              <input
                id="kp-edit-title"
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                className="kp-input w-full px-3 py-2 text-xs"
              />
            </div>

            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-edit-group">
                Group
              </label>
              <select
                id="kp-edit-group"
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

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-edit-user">
                Username / Account ID
              </label>
              <input
                id="kp-edit-user"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="kp-input w-full px-3 py-2 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-edit-type">
                Entry Type
              </label>
              <select
                id="kp-edit-type"
                value={entryType}
                onChange={(e) => setEntryType(e.target.value as EntryType)}
                className="kp-input w-full px-3 py-2 text-xs"
              >
                <option value="login">Login Credential</option>
                <option value="banking">Banking / Financial</option>
                <option value="ssh">SSH Key / API Token</option>
                <option value="passkey">Passkey / FIDO2</option>
                <option value="note">Secure Note / Checklist</option>
              </select>
            </div>
          </div>

          {entryType !== 'note' && (
            <div>
              <div className="mb-1 flex items-center justify-between">
                <label className="font-medium" htmlFor="kp-edit-pass">
                  Password / Secret
                </label>
                <button
                  type="button"
                  onClick={handleQuickRotate}
                  className="inline-flex items-center gap-1 text-[11px] font-semibold"
                  style={{ color: 'var(--kp-accent)' }}
                >
                  <Wand2 className="h-3 w-3" />
                  <span>Generate Strong (22 chars)</span>
                </button>
              </div>
              <div className="flex gap-1.5">
                <input
                  id="kp-edit-pass"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="kp-input kp-mono flex-1 px-3 py-2 text-xs"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  className="rounded-lg border px-2.5"
                  style={{ borderColor: 'var(--kp-border-strong)' }}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              <div className="mt-1.5 flex items-center justify-between text-[11px]" style={{ color: 'var(--kp-text-subtle)' }}>
                <span style={{ color: strengthColor }}>
                  {metrics.entropyBits} bits ({metrics.strength})
                </span>
                <span>Offline crack est.: {metrics.crackTimeLabel}</span>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-edit-url">
                URL / Endpoint
              </label>
              <input
                id="kp-edit-url"
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://example.com"
                className="kp-input w-full px-3 py-2 text-xs"
              />
            </div>

            <div>
              <label className="mb-1 block font-medium" htmlFor="kp-edit-totp">
                TOTP Base32 Secret (optional)
              </label>
              <input
                id="kp-edit-totp"
                type="text"
                value={totpSecret}
                onChange={(e) => setTotpSecret(e.target.value)}
                placeholder="JBSWY3DPEHPK3PXP"
                className="kp-input kp-mono w-full px-3 py-2 text-xs"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block font-medium" htmlFor="kp-edit-tags">
              Tags (comma separated)
            </label>
            <input
              id="kp-edit-tags"
              type="text"
              value={tagsText}
              onChange={(e) => setTagsText(e.target.value)}
              className="kp-input w-full px-3 py-2 text-xs"
            />
          </div>

          <div>
            <label className="mb-1 block font-medium" htmlFor="kp-edit-notes">
              Notes
            </label>
            <textarea
              id="kp-edit-notes"
              rows={6}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              className="kp-input w-full px-3 py-2 text-xs leading-relaxed"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setEditing(false)}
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
              <Save className="h-3.5 w-3.5" />
              <span>Save Changes</span>
            </button>
          </div>
        </form>
      ) : (
        <div className="mt-4 space-y-4">
          {/* Username */}
          {entry.username && (
            <div className="kp-surface-muted rounded-lg border p-3">
              <div className="text-[11px] font-medium" style={{ color: 'var(--kp-text-subtle)' }}>
                Username
              </div>
              <div className="mt-1 flex items-center justify-between gap-2">
                <span className="kp-mono truncate text-xs font-medium">{entry.username}</span>
                <button
                  type="button"
                  onClick={() => void copyToClipboard('Username', entry.username)}
                  className="inline-flex shrink-0 items-center gap-1 rounded border px-2 py-1 text-[11px] font-medium"
                  style={{ borderColor: 'var(--kp-border-strong)', backgroundColor: 'var(--kp-surface)' }}
                >
                  {copiedField === 'Username' ? (
                    <Check className="h-3 w-3" style={{ color: 'var(--kp-accent)' }} />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  <span>{copiedField === 'Username' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
          )}

          {/* Password + Entropy Meter */}
          {entry.entryType !== 'note' && (
            <div className="kp-surface-muted rounded-lg border p-3">
              <div className="flex items-center justify-between text-[11px]" style={{ color: 'var(--kp-text-subtle)' }}>
                <span>Password</span>
                <span className="kp-mono font-semibold" style={{ color: strengthColor }}>
                  {metrics.entropyBits} bits · {metrics.strength}
                </span>
              </div>

              <div className="mt-1.5 flex items-center justify-between gap-2">
                <span className="kp-mono truncate text-sm font-semibold tracking-wider">
                  {showPassword ? entry.password : '••••••••••••••••••••'}
                </span>
                <div className="flex shrink-0 items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="rounded border p-1.5"
                    style={{ borderColor: 'var(--kp-border-strong)', backgroundColor: 'var(--kp-surface)' }}
                    aria-label={showPassword ? 'Hide password' : 'Reveal password'}
                    title={showPassword ? 'Hide password' : 'Reveal password'}
                  >
                    {showPassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                  <button
                    type="button"
                    onClick={() => void copyToClipboard('Password', entry.password)}
                    className="inline-flex items-center gap-1 rounded border px-2 py-1.5 text-[11px] font-medium"
                    style={{ borderColor: 'var(--kp-border-strong)', backgroundColor: 'var(--kp-surface)' }}
                  >
                    {copiedField === 'Password' ? (
                      <Check className="h-3 w-3" style={{ color: 'var(--kp-accent)' }} />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    <span>{copiedField === 'Password' ? 'Copied' : 'Copy'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleQuickRotate}
                    className="inline-flex items-center gap-1 rounded border px-2 py-1.5 text-[11px] font-medium"
                    style={{
                      borderColor: 'var(--kp-accent-border)',
                      backgroundColor: 'var(--kp-accent-soft)',
                    }}
                    title="Generate a fresh 22-char CSPRNG password"
                  >
                    <Wand2 className="h-3 w-3" style={{ color: 'var(--kp-accent)' }} />
                    <span>Rotate</span>
                  </button>
                </div>
              </div>

              <div
                className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full"
                style={{ backgroundColor: 'var(--kp-surface-elevated)' }}
              >
                <div
                  className="h-full rounded-full transition-all"
                  style={{
                    width: `${Math.min(100, Math.round((metrics.entropyBits / 120) * 100))}%`,
                    backgroundColor: strengthColor,
                  }}
                />
              </div>

              <div className="mt-1.5 flex items-center justify-between text-[11px]" style={{ color: 'var(--kp-text-subtle)' }}>
                <span>Est. crack time: {metrics.crackTimeLabel}</span>
                <span>Changed {entry.passwordChangedAt.slice(0, 10)}</span>
              </div>
            </div>
          )}

          {/* Live RFC 6238 TOTP */}
          {entry.totpSecret && (
            <TotpCard
              secret={entry.totpSecret}
              onCopyCode={() => onNotify('6-digit TOTP code copied to clipboard.')}
            />
          )}

          {/* URL */}
          {entry.url && (
            <div className="kp-surface-muted rounded-lg border p-3">
              <div className="text-[11px] font-medium" style={{ color: 'var(--kp-text-subtle)' }}>
                URL / Resource
              </div>
              <div className="mt-1 flex items-center justify-between gap-2">
                <span className="kp-mono truncate text-xs" style={{ color: 'var(--kp-info)' }}>
                  {entry.url}
                </span>
                <div className="flex shrink-0 items-center gap-1">
                  <button
                    type="button"
                    onClick={() => void copyToClipboard('URL', entry.url)}
                    className="rounded border px-2 py-1 text-[11px] font-medium"
                    style={{ borderColor: 'var(--kp-border-strong)', backgroundColor: 'var(--kp-surface)' }}
                  >
                    Copy
                  </button>
                  {/^https?:\/\//iu.test(entry.url) && (
                    <a
                      href={entry.url}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="rounded border p-1"
                      style={{ borderColor: 'var(--kp-border-strong)', backgroundColor: 'var(--kp-surface)' }}
                      title="Open URL in new tab"
                    >
                      <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* Tags */}
          {entry.tags.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <Tag className="h-3.5 w-3.5" style={{ color: 'var(--kp-text-subtle)' }} />
              {entry.tags.map((tag) => (
                <span
                  key={tag}
                  className="rounded-full border px-2.5 py-0.5 text-[11px]"
                  style={{
                    borderColor: 'var(--kp-border)',
                    backgroundColor: 'var(--kp-surface-muted)',
                    color: 'var(--kp-text-muted)',
                  }}
                >
                  #{tag}
                </span>
              ))}
            </div>
          )}

          {/* Notes */}
          <div className="kp-surface-muted rounded-lg border p-3.5">
            <div className="mb-1.5 flex items-center justify-between">
              <span className="text-[11px] font-medium" style={{ color: 'var(--kp-text-subtle)' }}>
                Notes
              </span>
              {securityReport && securityReport.issues.length === 0 && (
                <span
                  className="inline-flex items-center gap-1 text-[11px] font-medium"
                  style={{ color: 'var(--kp-accent)' }}
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  No audit issues
                </span>
              )}
            </div>
            <pre
              className="whitespace-pre-wrap break-words font-sans text-xs leading-relaxed"
              style={{ color: entry.notes ? 'var(--kp-text)' : 'var(--kp-text-subtle)' }}
            >
              {entry.notes || 'No notes attached to this entry.'}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};
