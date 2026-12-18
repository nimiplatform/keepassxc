import React, { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Wand2,
} from 'lucide-react';
import {
  analyzePasswordEntropy,
  DEFAULT_PASSPHRASE_OPTIONS,
  DEFAULT_PASSWORD_OPTIONS,
  generatePassphrase,
  generatePassword,
} from '@/core/security';
import type {
  PassphraseGeneratorOptions,
  PasswordGeneratorOptions,
  PasswordStrengthLevel,
  VaultEntry,
} from '@/core/types';

interface PasswordGeneratorViewProps {
  readonly selectedEntry: VaultEntry | null;
  readonly onApplyToSelectedEntry: (generatedPassword: string) => void;
  readonly onNotify: (message: string) => void;
}

const STRENGTH_COLOR: Record<PasswordStrengthLevel, string> = {
  critical: 'var(--kp-danger)',
  weak: 'var(--kp-danger)',
  fair: 'var(--kp-warn)',
  strong: 'var(--kp-accent-classic)',
  excellent: 'var(--kp-accent)',
};

const STRENGTH_LABEL: Record<PasswordStrengthLevel, string> = {
  critical: 'Critical',
  weak: 'Weak',
  fair: 'Fair',
  strong: 'Strong',
  excellent: 'Excellent',
};

function renderColorizedPassword(secret: string): React.ReactNode {
  return [...secret].map((ch, idx) => {
    let color = 'var(--kp-text)';
    if (/[0-9]/u.test(ch)) {
      color = '#2563eb';
    } else if (/[^a-zA-Z0-9\s]/u.test(ch)) {
      color = '#d97706';
    }
    return (
      <span key={`${idx}-${ch}`} style={{ color }}>
        {ch}
      </span>
    );
  });
}

export const PasswordGeneratorView: React.FC<PasswordGeneratorViewProps> = ({
  selectedEntry,
  onApplyToSelectedEntry,
  onNotify,
}) => {
  const [mode, setMode] = useState<'password' | 'passphrase'>('password');
  const [passwordOpts, setPasswordOpts] = useState<PasswordGeneratorOptions>(
    DEFAULT_PASSWORD_OPTIONS,
  );
  const [passphraseOpts, setPassphraseOpts] = useState<PassphraseGeneratorOptions>(
    DEFAULT_PASSPHRASE_OPTIONS,
  );
  const [value, setValue] = useState<string>(() =>
    generatePassword(DEFAULT_PASSWORD_OPTIONS),
  );
  const [copied, setCopied] = useState(false);

  const metrics = useMemo(() => analyzePasswordEntropy(value), [value]);

  const regenerate = (
    nextMode: 'password' | 'passphrase' = mode,
    nextPassOpts: PasswordGeneratorOptions = passwordOpts,
    nextPhraseOpts: PassphraseGeneratorOptions = passphraseOpts,
  ) => {
    const generated =
      nextMode === 'password'
        ? generatePassword(nextPassOpts)
        : generatePassphrase(nextPhraseOpts);
    setValue(generated);
  };

  const handleModeSwitch = (nextMode: 'password' | 'passphrase') => {
    setMode(nextMode);
    regenerate(nextMode, passwordOpts, passphraseOpts);
  };

  const handlePasswordOptChange = (patch: Partial<PasswordGeneratorOptions>) => {
    const next = { ...passwordOpts, ...patch };
    // Ensure at least one character class remains enabled
    if (!next.uppercase && !next.lowercase && !next.digits && !next.symbols) {
      next.lowercase = true;
    }
    setPasswordOpts(next);
    regenerate('password', next, passphraseOpts);
  };

  const handlePassphraseOptChange = (patch: Partial<PassphraseGeneratorOptions>) => {
    const next = { ...passphraseOpts, ...patch };
    setPassphraseOpts(next);
    regenerate('passphrase', passwordOpts, next);
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard?.writeText(value);
    } catch {
      // Ignore clipboard failures in restricted environments
    }
    setCopied(true);
    onNotify('Generated secret copied to clipboard.');
    window.setTimeout(() => setCopied(false), 1800);
  };

  const barPercent = Math.min(100, Math.round((metrics.entropyBits / 128) * 100));

  return (
    <div className="kp-scrollbar h-full overflow-y-auto p-6">
      <div className="mx-auto max-w-3xl space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-semibold">
              <KeyRound className="h-5 w-5" style={{ color: 'var(--kp-accent)' }} />
              <span>Cryptographic Password &amp; Passphrase Generator</span>
            </h1>
            <p className="mt-0.5 text-xs" style={{ color: 'var(--kp-text-muted)' }}>
              Powered locally by Web Crypto CSPRNG (<code>crypto.getRandomValues</code>) with
              unbiased rejection sampling.
            </p>
          </div>

          <div
            className="inline-flex rounded-lg border p-0.5 text-xs font-medium"
            style={{ borderColor: 'var(--kp-border)', backgroundColor: 'var(--kp-surface)' }}
          >
            <button
              type="button"
              onClick={() => handleModeSwitch('password')}
              className="rounded-md px-3 py-1.5 transition"
              style={
                mode === 'password'
                  ? { backgroundColor: 'var(--kp-accent)', color: '#ffffff' }
                  : { color: 'var(--kp-text-muted)' }
              }
            >
              Password
            </button>
            <button
              type="button"
              onClick={() => handleModeSwitch('passphrase')}
              className="rounded-md px-3 py-1.5 transition"
              style={
                mode === 'passphrase'
                  ? { backgroundColor: 'var(--kp-accent)', color: '#ffffff' }
                  : { color: 'var(--kp-text-muted)' }
              }
            >
              Diceware Passphrase
            </button>
          </div>
        </div>

        {/* Live generated password showcase */}
        <div className="kp-surface rounded-xl border p-5 shadow-xs">
          <div
            className="kp-mono break-all rounded-lg border px-4 py-4 text-lg font-semibold leading-relaxed tracking-wide select-all"
            style={{
              borderColor: 'var(--kp-border-strong)',
              backgroundColor: 'var(--kp-surface-muted)',
            }}
            data-testid="kp-generated-output"
          >
            {renderColorizedPassword(value)}
          </div>

          <div className="mt-4 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2">
                <span
                  className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-semibold"
                  style={{
                    backgroundColor: 'var(--kp-surface-elevated)',
                    color: STRENGTH_COLOR[metrics.strength],
                  }}
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {STRENGTH_LABEL[metrics.strength]}
                </span>
                <span className="kp-mono font-medium">
                  {metrics.entropyBits.toFixed(1)} bits
                </span>
                <span style={{ color: 'var(--kp-text-subtle)' }}>
                  (Shannon: {metrics.shannonBits.toFixed(1)} bits · Pool: {metrics.poolSize} chars)
                </span>
              </div>
              <span style={{ color: 'var(--kp-text-muted)' }}>
                Est. offline crack time (10B/s):{' '}
                <strong style={{ color: 'var(--kp-text)' }}>{metrics.crackTimeLabel}</strong>
              </span>
            </div>

            <div
              className="h-2 w-full overflow-hidden rounded-full"
              style={{ backgroundColor: 'var(--kp-surface-elevated)' }}
            >
              <div
                className="h-full rounded-full transition-all duration-200"
                style={{
                  width: `${barPercent}%`,
                  backgroundColor: STRENGTH_COLOR[metrics.strength],
                }}
              />
            </div>
          </div>

          <div className="mt-4 flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => regenerate()}
              className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold text-white transition hover:opacity-95"
              style={{ backgroundColor: 'var(--kp-accent)' }}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Regenerate</span>
            </button>

            <button
              type="button"
              onClick={() => void handleCopy()}
              className="inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-medium transition hover:opacity-90"
              style={{
                borderColor: 'var(--kp-border-strong)',
                backgroundColor: 'var(--kp-surface)',
              }}
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5" style={{ color: 'var(--kp-accent)' }} />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  <span>Copy Secret</span>
                </>
              )}
            </button>

            {selectedEntry && selectedEntry.entryType !== 'note' && (
              <button
                type="button"
                onClick={() => onApplyToSelectedEntry(value)}
                className="inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-medium transition hover:opacity-90"
                style={{
                  borderColor: 'var(--kp-accent-border)',
                  backgroundColor: 'var(--kp-accent-soft)',
                  color: 'var(--kp-text)',
                }}
              >
                <Wand2 className="h-3.5 w-3.5" style={{ color: 'var(--kp-accent)' }} />
                <span>Apply to &ldquo;{selectedEntry.title}&rdquo;</span>
              </button>
            )}
          </div>
        </div>

        {/* Mode Options */}
        <div className="kp-surface rounded-xl border p-5">
          {mode === 'password' ? (
            <div className="space-y-4">
              <div>
                <div className="mb-1.5 flex items-center justify-between text-xs font-medium">
                  <label htmlFor="kp-gen-length">Password Length</label>
                  <span className="kp-mono rounded border px-2 py-0.5" style={{ borderColor: 'var(--kp-border)' }}>
                    {passwordOpts.length} characters
                  </span>
                </div>
                <input
                  id="kp-gen-length"
                  type="range"
                  min={8}
                  max={64}
                  value={passwordOpts.length}
                  onChange={(e) =>
                    handlePasswordOptChange({ length: Number(e.target.value) })
                  }
                  className="w-full accent-[#16a34a]"
                />
                <div className="mt-1 flex justify-between text-[11px]" style={{ color: 'var(--kp-text-subtle)' }}>
                  <span>8</span>
                  <span>20 (recommended)</span>
                  <span>32</span>
                  <span>64</span>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                {(
                  [
                    ['uppercase', 'Uppercase Letters (A–Z)'],
                    ['lowercase', 'Lowercase Letters (a–z)'],
                    ['digits', 'Numbers (0–9)'],
                    ['symbols', 'Special Symbols (!@#$%^&*)'],
                    ['excludeAmbiguous', 'Exclude Look-Alike Chars (0O1lI|)'],
                  ] as const
                ).map(([key, label]) => (
                  <label
                    key={key}
                    className="flex cursor-pointer items-center gap-2.5 rounded-lg border px-3 py-2 text-xs"
                    style={{
                      borderColor: 'var(--kp-border)',
                      backgroundColor: 'var(--kp-surface-muted)',
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={passwordOpts[key]}
                      onChange={(e) =>
                        handlePasswordOptChange({ [key]: e.target.checked })
                      }
                      className="h-4 w-4 accent-[#16a34a]"
                    />
                    <span>{label}</span>
                  </label>
                ))}
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <div className="mb-1.5 flex items-center justify-between text-xs font-medium">
                  <label htmlFor="kp-gen-words">Word Count (256-word Diceware · 8 bits/word)</label>
                  <span className="kp-mono rounded border px-2 py-0.5" style={{ borderColor: 'var(--kp-border)' }}>
                    {passphraseOpts.wordCount} words
                  </span>
                </div>
                <input
                  id="kp-gen-words"
                  type="range"
                  min={4}
                  max={10}
                  value={passphraseOpts.wordCount}
                  onChange={(e) =>
                    handlePassphraseOptChange({ wordCount: Number(e.target.value) })
                  }
                  className="w-full accent-[#16a34a]"
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs font-medium" htmlFor="kp-gen-sep">
                    Word Separator
                  </label>
                  <select
                    id="kp-gen-sep"
                    value={passphraseOpts.separator}
                    onChange={(e) =>
                      handlePassphraseOptChange({
                        separator: e.target.value as PassphraseGeneratorOptions['separator'],
                      })
                    }
                    className="kp-input w-full px-2.5 py-2 text-xs"
                  >
                    <option value="-">Hyphen (-)</option>
                    <option value=".">Period (.)</option>
                    <option value="_">Underscore (_)</option>
                    <option value=" ">Space ( )</option>
                  </select>
                </div>

                <label
                  className="flex cursor-pointer items-center gap-2 rounded-lg border px-3 py-2 text-xs self-end"
                  style={{
                    borderColor: 'var(--kp-border)',
                    backgroundColor: 'var(--kp-surface-muted)',
                  }}
                >
                  <input
                    type="checkbox"
                    checked={passphraseOpts.capitalize}
                    onChange={(e) =>
                      handlePassphraseOptChange({ capitalize: e.target.checked })
                    }
                    className="h-4 w-4 accent-[#16a34a]"
                  />
                  <span>Capitalize Words</span>
                </label>

                <label
                  className="flex cursor-pointer items-center gap-2 rounded-lg border px-3 py-2 text-xs self-end"
                  style={{
                    borderColor: 'var(--kp-border)',
                    backgroundColor: 'var(--kp-surface-muted)',
                  }}
                >
                  <input
                    type="checkbox"
                    checked={passphraseOpts.appendNumber}
                    onChange={(e) =>
                      handlePassphraseOptChange({ appendNumber: e.target.checked })
                    }
                    className="h-4 w-4 accent-[#16a34a]"
                  />
                  <span>Add 2-Digit Number</span>
                </label>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
