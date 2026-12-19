import React, { useMemo, useRef, useState } from 'react';
import {
  BookmarkPlus,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Lock,
  ShieldCheck,
  Sparkles,
  Square,
  X,
} from 'lucide-react';
import { buildSanitizedAuditSummary } from '@/core/security';
import type { VaultDatabase, VaultHealthReport } from '@/core/types';
import {
  createRotationChecklistEntry,
  generateSecurityRotationPlan,
  SECURITY_ADVISOR_SLOT_ID,
} from '@/nimi/advisor';
import type { RequireRuntimeFn } from '@/nimi/runtime';
import type { VaultEntry } from '@/core/types';

interface SecurityAdvisorDrawerProps {
  readonly open: boolean;
  readonly vault: VaultDatabase;
  readonly report: VaultHealthReport;
  readonly onClose: () => void;
  readonly onSaveChecklistEntry: (entry: VaultEntry) => void | boolean | Promise<boolean>;
  readonly requireRuntimeFn?: RequireRuntimeFn;
}

export const SecurityAdvisorDrawer: React.FC<SecurityAdvisorDrawerProps> = ({
  open,
  vault,
  report,
  onClose,
  onSaveChecklistEntry,
  requireRuntimeFn,
}) => {
  const [focusNote, setFocusNote] = useState('');
  const [showMetadata, setShowMetadata] = useState(false);
  const [running, setRunning] = useState(false);
  const [outputText, setOutputText] = useState('');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const sanitizedPreview = useMemo(
    () => buildSanitizedAuditSummary(vault, report),
    [vault, report],
  );

  if (!open) return null;

  const handleRunAudit = async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setRunning(true);
    setErrorMessage(null);
    setSavedNotice(null);
    setOutputText('');

    const outcome = await generateSecurityRotationPlan({
      vault,
      report,
      focusNote,
      signal: controller.signal,
      onDelta: (_delta, accumulated) => {
        setOutputText(accumulated);
      },
      requireRuntimeFn,
    });

    if (abortRef.current === controller) {
      abortRef.current = null;
    }
    setRunning(false);

    if (outcome.status === 'completed') {
      setOutputText(outcome.planText);
      setErrorMessage(null);
    } else if (outcome.status === 'failed') {
      setErrorMessage(outcome.message);
      if (outcome.partialText) {
        setOutputText(outcome.partialText);
      }
    } else if (outcome.status === 'cancelled') {
      if (outcome.partialText) {
        setOutputText(outcome.partialText);
      }
    } else if (outcome.status === 'connection-required') {
      // `<nimi-shell>` slides out contextual Nimi Center guidance; stay quiet without red errors.
      setErrorMessage(null);
    }
  };

  const handleCancel = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setRunning(false);
  };

  const handleSaveToVault = async () => {
    const clean = outputText.trim();
    if (!clean) return;
    const checklistEntry = createRotationChecklistEntry(
      clean,
      report,
      vault.groups[0]?.id ?? 'general',
    );
    const result = onSaveChecklistEntry(checklistEntry);
    const saved = result instanceof Promise ? await result : result;
    if (saved !== false) {
      setSavedNotice(`Saved "${checklistEntry.title}" to your local vault.`);
    } else {
      setSavedNotice(null);
    }
  };

  return (
    <div
      className="fixed inset-y-0 right-0 z-40 flex w-full max-w-lg flex-col border-l shadow-2xl"
      style={{
        backgroundColor: 'var(--kp-surface)',
        borderColor: 'var(--kp-border-strong)',
      }}
      data-testid="kp-ai-drawer"
      role="dialog"
      aria-label="On-Device Security & Hygiene Coach"
    >
      {/* Header */}
      <div
        className="flex items-start justify-between gap-3 border-b px-5 py-4"
        style={{ borderColor: 'var(--kp-border)', backgroundColor: 'var(--kp-surface-muted)' }}
      >
        <div>
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4" style={{ color: 'var(--kp-accent)' }} />
            <h2 className="text-sm font-semibold">On-Device Security &amp; Hygiene Coach</h2>
          </div>
          <div
            className="mt-2 inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold"
            style={{
              borderColor: 'var(--kp-accent-border)',
              backgroundColor: 'var(--kp-accent-soft)',
              color: 'var(--kp-accent)',
            }}
          >
            <Lock className="h-3 w-3" />
            <span>Local-Only On-Device Inference · Raw Passwords Redacted</span>
          </div>
        </div>

        <button
          type="button"
          onClick={() => {
            handleCancel();
            onClose();
          }}
          aria-label="Close Security Coach drawer"
          className="rounded-lg border p-1.5 transition hover:opacity-80"
          style={{ borderColor: 'var(--kp-border-strong)' }}
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Body */}
      <div className="kp-scrollbar flex-1 space-y-4 overflow-y-auto p-5 text-xs">
        {/* Local-Only Model Slot Pill — mounted ONLY inside this on-demand drawer */}
        <div
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3.5 py-2.5"
          style={{
            borderColor: 'var(--kp-border)',
            backgroundColor: 'var(--kp-surface-muted)',
          }}
        >
          <div>
            <div className="text-[11px] font-semibold">Local Inference Model</div>
            <div className="text-[11px]" style={{ color: 'var(--kp-text-subtle)' }}>
              Enforced route: <code>local_only: true</code> (no cloud fallback)
            </div>
          </div>
          <nimi-model-pill slot-id={SECURITY_ADVISOR_SLOT_ID}></nimi-model-pill>
        </div>

        {/* Live Vault Hygiene Summary */}
        <div
          className="grid grid-cols-4 gap-2 rounded-lg border p-3 text-center"
          style={{ borderColor: 'var(--kp-border)', backgroundColor: 'var(--kp-surface-muted)' }}
        >
          <div>
            <div className="kp-mono text-base font-bold" style={{ color: 'var(--kp-accent)' }}>
              {report.score}
            </div>
            <div className="text-[10px]" style={{ color: 'var(--kp-text-subtle)' }}>Score</div>
          </div>
          <div>
            <div className="kp-mono text-base font-bold" style={{ color: 'var(--kp-danger)' }}>
              {report.weakEntries.length}
            </div>
            <div className="text-[10px]" style={{ color: 'var(--kp-text-subtle)' }}>Weak</div>
          </div>
          <div>
            <div className="kp-mono text-base font-bold" style={{ color: 'var(--kp-danger)' }}>
              {report.reusedEntryCount}
            </div>
            <div className="text-[10px]" style={{ color: 'var(--kp-text-subtle)' }}>Reused</div>
          </div>
          <div>
            <div className="kp-mono text-base font-bold" style={{ color: 'var(--kp-warn)' }}>
              {report.missingTotpEntries.length}
            </div>
            <div className="text-[10px]" style={{ color: 'var(--kp-text-subtle)' }}>No 2FA</div>
          </div>
        </div>

        {/* Inspectable Zero-Secret Metadata Payload */}
        <div className="rounded-lg border" style={{ borderColor: 'var(--kp-border)' }}>
          <button
            type="button"
            onClick={() => setShowMetadata((prev) => !prev)}
            className="flex w-full items-center justify-between px-3.5 py-2.5 text-left text-[11px] font-medium"
          >
            <span className="inline-flex items-center gap-1.5">
              <ShieldCheck className="h-3.5 w-3.5" style={{ color: 'var(--kp-accent)' }} />
              <span>Inspect Redacted Metadata Sent to Local Model (0 Secrets)</span>
            </span>
            {showMetadata ? (
              <ChevronDown className="h-3.5 w-3.5" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5" />
            )}
          </button>
          {showMetadata && (
            <pre
              className="kp-mono max-h-48 overflow-auto border-t p-3 text-[10px] leading-relaxed"
              style={{
                borderColor: 'var(--kp-border)',
                backgroundColor: 'var(--kp-surface-muted)',
                color: 'var(--kp-text-muted)',
              }}
            >
              {JSON.stringify(sanitizedPreview, null, 2)}
            </pre>
          )}
        </div>

        {/* Optional Focus Input */}
        <div>
          <label className="mb-1 block text-[11px] font-medium" htmlFor="kp-ai-focus">
            Optional Hardening Focus (never paste passwords here)
          </label>
          <input
            id="kp-ai-focus"
            type="text"
            value={focusNote}
            onChange={(e) => setFocusNote(e.target.value)}
            placeholder="e.g., Prioritize banking & developer accounts this weekend"
            className="kp-input w-full px-3 py-2 text-xs"
            disabled={running}
          />
        </div>

        {/* Primary Action Row */}
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleRunAudit()}
            disabled={running}
            data-testid="kp-ai-audit-btn"
            className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-xs font-semibold text-white transition hover:opacity-95 disabled:opacity-60"
            style={{ backgroundColor: 'var(--kp-accent)' }}
          >
            <Sparkles className="h-4 w-4" />
            <span>
              {running
                ? 'Analyzing Redacted Audit Locally...'
                : 'Generate Rotation & 2FA Plan'}
            </span>
          </button>

          {running && (
            <button
              type="button"
              onClick={handleCancel}
              className="inline-flex items-center gap-1 rounded-lg border px-3 py-2.5 text-xs font-medium"
              style={{ borderColor: 'var(--kp-border-strong)' }}
            >
              <Square className="h-3.5 w-3.5" />
              <span>Stop</span>
            </button>
          )}
        </div>

        {/* Error Display */}
        {errorMessage && (
          <div
            data-testid="kp-ai-error"
            className="rounded-lg border px-3.5 py-2.5 text-xs"
            style={{
              borderColor: 'var(--kp-danger)',
              backgroundColor: 'var(--kp-danger-soft)',
              color: 'var(--kp-danger)',
            }}
          >
            {errorMessage}
          </div>
        )}

        {/* Saved Confirmation */}
        {savedNotice && (
          <div
            className="flex items-center gap-2 rounded-lg border px-3.5 py-2.5 text-xs font-medium"
            style={{
              borderColor: 'var(--kp-accent-border)',
              backgroundColor: 'var(--kp-accent-soft)',
              color: 'var(--kp-accent)',
            }}
          >
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{savedNotice}</span>
          </div>
        )}

        {/* Output Plan */}
        {outputText && (
          <div className="space-y-3">
            <div
              className="rounded-xl border p-4"
              style={{
                borderColor: 'var(--kp-border-strong)',
                backgroundColor: 'var(--kp-surface-muted)',
              }}
            >
              <div className="mb-2 flex items-center justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wide" style={{ color: 'var(--kp-accent)' }}>
                  Vault Rotation &amp; 2FA Hardening Action Plan
                </span>
                <span className="text-[10px]" style={{ color: 'var(--kp-text-subtle)' }}>
                  AI-generated · On-device
                </span>
              </div>
              <pre
                data-testid="kp-ai-output"
                className="whitespace-pre-wrap break-words font-sans text-xs leading-relaxed"
                style={{ color: 'var(--kp-text)' }}
              >
                {outputText}
              </pre>
            </div>

            <button
              type="button"
              onClick={() => void handleSaveToVault()}
              disabled={running}
              data-testid="kp-ai-save-btn"
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg border px-4 py-2.5 text-xs font-semibold transition hover:opacity-90 disabled:opacity-60"
              style={{
                borderColor: 'var(--kp-accent-border)',
                backgroundColor: 'var(--kp-accent-soft)',
                color: 'var(--kp-text)',
              }}
            >
              <BookmarkPlus className="h-4 w-4" style={{ color: 'var(--kp-accent)' }} />
              <span>Save Rotation Checklist Note to Vault</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
