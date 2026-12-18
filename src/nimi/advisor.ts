import type {
  NimiLocalAppTextMessage,
  NimiLocalAppTextTurnEvent,
  NimiLocalAppTextTurnInput,
} from '@nimiplatform/sdk/app';
import {
  assertNoSecretsInPrompt,
  auditVaultHealth,
  buildSanitizedAuditSummary,
} from '@/core/security';
import type {
  SanitizedVaultAuditSummary,
  VaultDatabase,
  VaultEntry,
  VaultHealthReport,
} from '@/core/types';
import {
  isNimiConnectionRequiredResult,
  registerActiveNimiOperation,
  requireNimiRuntime,
  type NimiRequireRuntimeBlockedResult,
  type RequireRuntimeFn,
} from './runtime';

export const SECURITY_ADVISOR_SLOT_ID = 'security_advisor';
export const ADVISOR_MAX_TOKENS = 1600;

export type SecurityAdvisorOutcome =
  | {
      readonly status: 'completed';
      readonly planText: string;
      readonly sanitizedSummary: SanitizedVaultAuditSummary;
    }
  | { readonly status: 'cancelled'; readonly partialText: string }
  | {
      readonly status: 'connection-required';
      readonly blocked: NimiRequireRuntimeBlockedResult;
    }
  | {
      readonly status: 'failed';
      readonly message: string;
      readonly partialText: string;
    };

/**
 * Builds strictly redacted messages for the local-only On-Device Security Advisor.
 * Verifies with `assertNoSecretsInPrompt` that zero raw passwords, TOTP secrets,
 * or protected custom fields ever appear in the prompt text.
 */
export function buildSecurityAdvisorMessages(
  vault: VaultDatabase,
  report: VaultHealthReport = auditVaultHealth(vault),
  focusNote?: string,
): {
  readonly messages: readonly NimiLocalAppTextMessage[];
  readonly sanitizedSummary: SanitizedVaultAuditSummary;
} {
  const sanitizedSummary = buildSanitizedAuditSummary(vault, report);
  const cleanFocus = focusNote?.trim().slice(0, 240) ?? '';

  const systemText = [
    'You are the KeePassXC On-Device Security & Hygiene Coach running strictly locally on the user\'s device.',
    'You only receive redacted security metadata (entry titles, group names, entropy bit scores, password age in days, reuse counts, and hasTotp booleans). You never see raw passwords, TOTP secrets, usernames, URLs, or notes.',
    'Produce a clear, concise, actionable Vault Rotation & 2FA Hardening Action Plan using Markdown checklists (`- [ ] ...`):',
    '1. **Immediate Priority (Reused & Critical/Weak Credentials)** — rank highest-impact accounts (Banking, Email, Development, Admin/NAS) first, referencing exact entry titles and entropy/reuse metrics.',
    '2. **2FA / TOTP Hardening** — list accounts lacking TOTP (`hasTotp: false`) and concrete steps to enroll RFC 6238 TOTP or FIDO2 passkeys.',
    '3. **Stale Credential Rotation (> 365 days)** — recommend target entropy (>= 90 bits random or 5+ word Diceware passphrase) and rotation order.',
    '4. **Local Vault Hygiene Cadence** — 2-3 crisp habits for encrypted `.kpxc.json` backups and passphrase discipline.',
    'Never ask the user to paste raw passwords or secrets. Keep the plan direct, structured, and ready to save as a vault checklist note.',
  ].join('\n');

  const userPayload = {
    privacyContract: 'LOCAL_ONLY_REDACTED_METADATA',
    ...(cleanFocus ? { userFocus: cleanFocus } : {}),
    audit: sanitizedSummary,
  };
  const userText = [
    'Generate a prioritized Vault Rotation & 2FA Hardening Action Plan from this redacted local security audit:',
    JSON.stringify(userPayload, null, 2),
  ].join('\n\n');

  // Defense-in-depth fail-closed secret redaction verification
  assertNoSecretsInPrompt(`${systemText}\n${userText}`, vault);

  return {
    sanitizedSummary,
    messages: [
      { role: 'system', text: systemText },
      { role: 'user', text: userText },
    ],
  };
}

/**
 * Invokes the strictly local-only `security_advisor` slot on demand via Nimi Runtime.
 */
export async function generateSecurityRotationPlan(options: {
  readonly vault: VaultDatabase;
  readonly report?: VaultHealthReport;
  readonly focusNote?: string;
  readonly signal?: AbortSignal;
  readonly onDelta?: (delta: string, accumulated: string) => void;
  readonly requireRuntimeFn?: RequireRuntimeFn;
}): Promise<SecurityAdvisorOutcome> {
  const report = options.report ?? auditVaultHealth(options.vault);

  let built: {
    readonly messages: readonly NimiLocalAppTextMessage[];
    readonly sanitizedSummary: SanitizedVaultAuditSummary;
  };
  try {
    built = buildSecurityAdvisorMessages(options.vault, report, options.focusNote);
  } catch (error) {
    return {
      status: 'failed',
      message: error instanceof Error ? error.message : String(error),
      partialText: '',
    };
  }

  const requireFn = options.requireRuntimeFn ?? requireNimiRuntime;
  const runtime = await requireFn({
    feature: 'On-Device Security Advisor',
    slotId: SECURITY_ADVISOR_SLOT_ID,
    ...(options.signal ? { signal: options.signal } : {}),
  });

  if (isNimiConnectionRequiredResult(runtime) || !runtime.ok) {
    return { status: 'connection-required', blocked: runtime };
  }

  const { scope } = runtime;
  if (scope.signal.aborted || options.signal?.aborted) {
    return { status: 'cancelled', partialText: '' };
  }

  let cancelled = false;
  let cancelStreamFn: (() => Promise<void>) | null = null;
  const triggerCancel = () => {
    if (cancelled) return;
    cancelled = true;
    void cancelStreamFn?.().catch(() => undefined);
  };

  const unregister = registerActiveNimiOperation(triggerCancel);
  options.signal?.addEventListener('abort', triggerCancel, { once: true });
  scope.signal.addEventListener('abort', triggerCancel, { once: true });

  let accumulated = '';
  try {
    const turnInput: NimiLocalAppTextTurnInput = {
      selection: { slotId: SECURITY_ADVISOR_SLOT_ID },
      messages: [...built.messages],
      maxTokens: ADVISOR_MAX_TOKENS,
      temperature: 0.3,
    };

    const stream = await scope.client.ai.text.streamTurn(turnInput);
    cancelStreamFn = () => stream.cancel();

    if (cancelled || scope.signal.aborted || options.signal?.aborted) {
      await stream.cancel().catch(() => undefined);
      return { status: 'cancelled', partialText: accumulated };
    }

    for await (const event of stream as AsyncIterable<NimiLocalAppTextTurnEvent>) {
      if (cancelled || scope.signal.aborted || options.signal?.aborted) {
        await stream.cancel().catch(() => undefined);
        return { status: 'cancelled', partialText: accumulated };
      }

      if (event.type === 'delta' && event.text) {
        accumulated += event.text;
        options.onDelta?.(event.text, accumulated);
      } else if (event.type === 'failed') {
        const hint = event.actionHint ? ` (${event.actionHint})` : '';
        return {
          status: 'failed',
          message: `${event.reasonCode || 'Local AI security audit failed'}${hint}`,
          partialText: accumulated,
        };
      } else if (event.type === 'completed') {
        const cleanPlan = accumulated.trim();
        if (!cleanPlan) {
          return {
            status: 'failed',
            message: 'On-device model returned an empty security plan. Please try again.',
            partialText: '',
          };
        }
        return {
          status: 'completed',
          planText: cleanPlan,
          sanitizedSummary: built.sanitizedSummary,
        };
      }
    }

    if (cancelled) {
      return { status: 'cancelled', partialText: accumulated };
    }
    const finalPlan = accumulated.trim();
    if (!finalPlan) {
      return {
        status: 'failed',
        message: 'On-device model completed without returning checklist text.',
        partialText: '',
      };
    }
    return {
      status: 'completed',
      planText: finalPlan,
      sanitizedSummary: built.sanitizedSummary,
    };
  } catch (error) {
    if (cancelled || scope.signal.aborted || options.signal?.aborted) {
      return { status: 'cancelled', partialText: accumulated };
    }
    return {
      status: 'failed',
      message: error instanceof Error ? error.message : String(error),
      partialText: accumulated,
    };
  } finally {
    unregister();
    options.signal?.removeEventListener('abort', triggerCancel);
    scope.signal.removeEventListener('abort', triggerCancel);
  }
}

/**
 * Packages a generated rotation & 2FA hardening checklist as a local Vault Note entry.
 */
export function createRotationChecklistEntry(
  planText: string,
  report: VaultHealthReport,
  groupId: string = 'general',
  now: Date = new Date(),
): VaultEntry {
  const iso = now.toISOString();
  const dateLabel = iso.slice(0, 10);
  const header = [
    `# Vault Rotation & 2FA Checklist — ${dateLabel}`,
    `Health Score at Audit: ${report.score}/100 (Grade ${report.grade})`,
    `Findings: ${report.weakEntries.length} weak · ${report.reusedEntryCount} reused · ${report.missingTotpEntries.length} missing 2FA · ${report.staleEntries.length} stale`,
    `Inference Mode: Strictly Local On-Device (Raw Passwords Redacted)`,
    '',
    '---',
    '',
  ].join('\n');

  return {
    id: `checklist-${now.getTime()}-${Math.random().toString(36).slice(2, 6)}`,
    groupId,
    title: `Security Rotation Checklist (${dateLabel} · ${report.score}/100)`,
    username: 'on-device-audit',
    password: '',
    url: '',
    notes: `${header}${planText.trim()}`,
    tags: ['security-audit', 'rotation-checklist', 'local-only-ai'],
    favorite: true,
    entryType: 'note',
    createdAt: iso,
    updatedAt: iso,
    passwordChangedAt: iso,
  };
}
