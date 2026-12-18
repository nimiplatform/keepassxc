import React, { useState } from 'react';
import { Eye, EyeOff, Lock, RotateCcw, ShieldCheck, Unlock } from 'lucide-react';
import { decryptVault, VaultCryptoError } from '@/core/crypto';
import type { EncryptedVaultEnvelope, VaultDatabase } from '@/core/types';
import { KeePassLogo } from './KeePassLogo';

interface LockScreenProps {
  readonly envelope: EncryptedVaultEnvelope;
  readonly onUnlock: (vault: VaultDatabase, passphrase: string) => void;
  readonly onResetToDemo: () => void;
}

export const LockScreen: React.FC<LockScreenProps> = ({
  envelope,
  onUnlock,
  onResetToDemo,
}) => {
  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [unlocking, setUnlocking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passphrase) return;
    setUnlocking(true);
    setError(null);
    try {
      const vault = await decryptVault(envelope, passphrase);
      onUnlock(vault, passphrase);
    } catch (err) {
      if (err instanceof VaultCryptoError) {
        setError(err.message);
      } else {
        setError(err instanceof Error ? err.message : 'Unable to unlock encrypted vault.');
      }
    } finally {
      setUnlocking(false);
    }
  };

  return (
    <div className="flex h-full w-full items-center justify-center p-6">
      <div
        className="kp-surface w-full max-w-md rounded-2xl border p-7 shadow-xl"
        data-testid="kp-lock-screen"
      >
        <div className="flex flex-col items-center text-center">
          <KeePassLogo size={56} locked />
          <h1 className="mt-4 text-lg font-bold">{envelope.vaultName}</h1>
          <p className="mt-1 text-xs" style={{ color: 'var(--kp-text-muted)' }}>
            Vault is locked locally ({envelope.entryCount} encrypted entries).
          </p>
          <div
            className="mt-3 inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[11px] font-medium"
            style={{
              borderColor: 'var(--kp-accent-border)',
              backgroundColor: 'var(--kp-accent-soft)',
              color: 'var(--kp-accent)',
            }}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>
              {envelope.cipher} · {envelope.kdf} ({envelope.iterations.toLocaleString()} rounds)
            </span>
          </div>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-6 space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium" htmlFor="kp-unlock-pass">
              Master Passphrase
            </label>
            <div className="flex gap-1.5">
              <input
                id="kp-unlock-pass"
                type={showPassphrase ? 'text' : 'password'}
                autoFocus
                required
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Enter master passphrase to decrypt..."
                className="kp-input kp-mono flex-1 px-3 py-2.5 text-sm"
                data-testid="kp-unlock-input"
              />
              <button
                type="button"
                onClick={() => setShowPassphrase((p) => !p)}
                className="rounded-lg border px-3"
                style={{ borderColor: 'var(--kp-border-strong)' }}
                aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
              >
                {showPassphrase ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          {error && (
            <div
              className="rounded-lg border px-3 py-2 text-xs"
              style={{
                borderColor: 'var(--kp-danger)',
                backgroundColor: 'var(--kp-danger-soft)',
                color: 'var(--kp-danger)',
              }}
              data-testid="kp-unlock-error"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={unlocking || !passphrase}
            data-testid="kp-unlock-btn"
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-semibold text-white transition hover:opacity-95 disabled:opacity-60"
            style={{ backgroundColor: 'var(--kp-accent)' }}
          >
            {unlocking ? <Lock className="h-4 w-4 animate-pulse" /> : <Unlock className="h-4 w-4" />}
            <span>{unlocking ? 'Deriving Key & Decrypting...' : 'Unlock Vault'}</span>
          </button>
        </form>

        <div className="mt-5 border-t pt-4 text-center" style={{ borderColor: 'var(--kp-border)' }}>
          <button
            type="button"
            onClick={onResetToDemo}
            className="inline-flex items-center gap-1.5 text-xs font-medium underline-offset-2 hover:underline"
            style={{ color: 'var(--kp-text-subtle)' }}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Reset to Fresh Demo Vault</span>
          </button>
        </div>
      </div>
    </div>
  );
};
