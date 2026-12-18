import React, { useEffect, useState } from 'react';
import { Check, Copy, ShieldCheck } from 'lucide-react';
import { generateTotp } from '@/core/security';
import type { TotpResult } from '@/core/types';

interface TotpCardProps {
  readonly secret: string;
  readonly onCopyCode?: (code: string) => void;
}

export const TotpCard: React.FC<TotpCardProps> = ({ secret, onCopyCode }) => {
  const [totp, setTotp] = useState<TotpResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;

    const refresh = async () => {
      try {
        const result = await generateTotp(secret);
        if (active) {
          setTotp(result);
          setError(null);
        }
      } catch (err) {
        if (active) {
          setTotp(null);
          setError(err instanceof Error ? err.message : 'Invalid Base32 TOTP secret.');
        }
      }
    };

    void refresh();
    const timer = window.setInterval(() => {
      void refresh();
    }, 1000);

    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [secret]);

  const handleCopy = async () => {
    if (!totp) return;
    try {
      await navigator.clipboard?.writeText(totp.code);
    } catch {
      // Clipboard may be unavailable in restricted environments
    }
    onCopyCode?.(totp.code);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  if (error) {
    return (
      <div
        className="rounded-lg border px-3 py-2.5 text-xs"
        style={{
          borderColor: 'var(--kp-danger)',
          backgroundColor: 'var(--kp-danger-soft)',
          color: 'var(--kp-danger)',
        }}
      >
        Invalid TOTP secret: {error}
      </div>
    );
  }

  const radius = 16;
  const circumference = 2 * Math.PI * radius;
  const ratio = totp?.progressRatio ?? 1;
  const dashOffset = circumference * (1 - ratio);
  const urgent = (totp?.remainingSeconds ?? 30) <= 6;

  return (
    <div
      className="flex items-center justify-between gap-3 rounded-lg border px-3.5 py-2.5"
      style={{
        borderColor: 'var(--kp-accent-border)',
        backgroundColor: 'var(--kp-accent-soft)',
      }}
      data-testid="kp-totp-card"
    >
      <div className="flex items-center gap-3">
        <div className="relative flex h-10 w-10 items-center justify-center">
          <svg className="h-10 w-10 -rotate-90" viewBox="0 0 40 40" aria-hidden="true">
            <circle
              cx="20"
              cy="20"
              r={radius}
              stroke="var(--kp-border-strong)"
              strokeWidth="3.2"
              fill="none"
            />
            <circle
              cx="20"
              cy="20"
              r={radius}
              stroke={urgent ? 'var(--kp-warn)' : 'var(--kp-accent)'}
              strokeWidth="3.2"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              fill="none"
              style={{ transition: 'stroke-dashoffset 0.35s linear' }}
            />
          </svg>
          <span
            className="kp-mono absolute text-[11px] font-semibold"
            style={{ color: urgent ? 'var(--kp-warn)' : 'var(--kp-text)' }}
          >
            {totp?.remainingSeconds ?? 30}s
          </span>
        </div>
        <div>
          <div className="flex items-center gap-1.5 text-[11px] font-medium" style={{ color: 'var(--kp-text-muted)' }}>
            <ShieldCheck className="h-3.5 w-3.5" style={{ color: 'var(--kp-accent)' }} />
            <span>RFC 6238 TOTP · HMAC-SHA1</span>
          </div>
          <div
            className="kp-mono text-xl font-bold tracking-widest"
            style={{ color: 'var(--kp-text)' }}
            data-testid="kp-totp-code"
          >
            {totp?.formattedCode ?? '--- ---'}
          </div>
        </div>
      </div>

      <button
        type="button"
        onClick={() => void handleCopy()}
        className="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition hover:opacity-90"
        style={{
          borderColor: 'var(--kp-accent-border)',
          backgroundColor: 'var(--kp-surface)',
          color: 'var(--kp-text)',
        }}
        title="Copy 6-digit TOTP code"
      >
        {copied ? (
          <>
            <Check className="h-3.5 w-3.5" style={{ color: 'var(--kp-accent)' }} />
            <span>Copied</span>
          </>
        ) : (
          <>
            <Copy className="h-3.5 w-3.5" />
            <span>Copy 2FA</span>
          </>
        )}
      </button>
    </div>
  );
};
