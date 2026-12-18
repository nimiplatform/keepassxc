import {
  getNimiShell,
  requireNimiRuntime,
  waitForNimiShell,
  type NimiAppScope,
  type NimiRequireRuntimeResult,
  type NimiShellElement,
} from '@nimiplatform/app-shell';
import type {
  NimiAppIntegrationProvider,
  NimiIntegrationProviderOperation,
} from '@nimiplatform/sdk/app';
import { auditVaultHealth } from '@/core/security';
import { loadPersistedVaultState } from '@/core/storage';
import type { EncryptedVaultEnvelope, HealthGrade, VaultDatabase } from '@/core/types';

export const KEEPASSXC_INTEGRATION_ID = 'io.github.nimiplatform.keepassxc.audit.v1';
export const KEEPASSXC_INTEGRATION_DISPLAY_NAME =
  'KeePassXC · Privacy-Safe Vault Health Summary';
export const AUDIT_GET_HEALTH_SUMMARY_OP = 'audit.get_health_summary';

export interface AuditHealthSummaryOutput {
  readonly vaultLocked: boolean;
  readonly vaultName: string;
  readonly healthScore: number | null;
  readonly grade: HealthGrade | null;
  readonly totalEntries: number;
  readonly auditedCredentialEntries: number;
  readonly weakPasswordCount: number;
  readonly reusedPasswordCount: number;
  readonly reusedGroupCount: number;
  readonly missingTotpCount: number;
  readonly stalePasswordCount: number;
  readonly strongPasswordCount: number;
  readonly averageEntropyBits: number | null;
  readonly groupCounts: readonly { readonly groupName: string; readonly count: number }[];
  readonly generatedAt: string;
}

const AUDIT_HEALTH_SUMMARY_INPUT_SCHEMA = JSON.stringify({
  type: 'object',
  additionalProperties: false,
  properties: {},
});

const AUDIT_HEALTH_SUMMARY_OUTPUT_SCHEMA = JSON.stringify({
  type: 'object',
  additionalProperties: false,
  properties: {
    vaultLocked: { type: 'boolean' },
    vaultName: { type: 'string' },
    healthScore: { type: ['integer', 'null'] },
    grade: { type: ['string', 'null'] },
    totalEntries: { type: 'integer' },
    auditedCredentialEntries: { type: 'integer' },
    weakPasswordCount: { type: 'integer' },
    reusedPasswordCount: { type: 'integer' },
    reusedGroupCount: { type: 'integer' },
    missingTotpCount: { type: 'integer' },
    stalePasswordCount: { type: 'integer' },
    strongPasswordCount: { type: 'integer' },
    averageEntropyBits: { type: ['number', 'null'] },
    groupCounts: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        properties: {
          groupName: { type: 'string' },
          count: { type: 'integer' },
        },
        required: ['groupName', 'count'],
      },
    },
    generatedAt: { type: 'string' },
  },
  required: [
    'vaultLocked',
    'vaultName',
    'healthScore',
    'grade',
    'totalEntries',
    'auditedCredentialEntries',
    'weakPasswordCount',
    'reusedPasswordCount',
    'reusedGroupCount',
    'missingTotpCount',
    'stalePasswordCount',
    'strongPasswordCount',
    'averageEntropyBits',
    'groupCounts',
    'generatedAt',
  ],
});

export const KEEPASSXC_INTEGRATION_OPERATIONS: readonly NimiIntegrationProviderOperation[] =
  Object.freeze([
    {
      name: AUDIT_GET_HEALTH_SUMMARY_OP,
      displayName: 'Get privacy-safe vault security health summary',
      description:
        'Returns aggregate KeePassXC security health metrics (health score, total/weak/reused/missing-2FA/stale counts, and per-group entry counts). Never exposes credentials, titles, usernames, passwords, TOTP secrets, or notes.',
      inputSchemaJson: AUDIT_HEALTH_SUMMARY_INPUT_SCHEMA,
      outputSchemaJson: AUDIT_HEALTH_SUMMARY_OUTPUT_SCHEMA,
      effect: 'read',
      supportsCancel: false,
      retryPolicy: 'none',
    },
  ]);

export interface KeePassAuditStateReader {
  readonly readVaultState: () => {
    readonly vault: VaultDatabase | null;
    readonly lockedEnvelope: EncryptedVaultEnvelope | null;
  };
}

/**
 * Computes ONLY aggregate, zero-credential health summary counts.
 * Zero entry titles, usernames, passwords, TOTP secrets, URLs, or notes are ever included.
 */
export function selectPrivacySafeAuditHealthSummary(
  state: {
    readonly vault: VaultDatabase | null;
    readonly lockedEnvelope: EncryptedVaultEnvelope | null;
  },
  now: Date = new Date(),
): AuditHealthSummaryOutput {
  if (!state.vault) {
    return {
      vaultLocked: true,
      vaultName: state.lockedEnvelope?.vaultName ?? 'Locked Vault',
      healthScore: null,
      grade: null,
      totalEntries: state.lockedEnvelope?.entryCount ?? 0,
      auditedCredentialEntries: 0,
      weakPasswordCount: 0,
      reusedPasswordCount: 0,
      reusedGroupCount: 0,
      missingTotpCount: 0,
      stalePasswordCount: 0,
      strongPasswordCount: 0,
      averageEntropyBits: null,
      groupCounts: [],
      generatedAt: now.toISOString(),
    };
  }

  const report = auditVaultHealth(state.vault, now);
  const countMap = new Map<string, number>();
  for (const g of state.vault.groups) {
    countMap.set(g.id, 0);
  }
  for (const e of state.vault.entries) {
    countMap.set(e.groupId, (countMap.get(e.groupId) ?? 0) + 1);
  }

  return {
    vaultLocked: false,
    vaultName: state.vault.name,
    healthScore: report.score,
    grade: report.grade,
    totalEntries: report.totalEntries,
    auditedCredentialEntries: report.auditedCredentialEntries,
    weakPasswordCount: report.weakEntries.length,
    reusedPasswordCount: report.reusedEntryCount,
    reusedGroupCount: report.reusedGroups.length,
    missingTotpCount: report.missingTotpEntries.length,
    stalePasswordCount: report.staleEntries.length,
    strongPasswordCount: report.strongEntriesCount,
    averageEntropyBits: report.averageEntropyBits,
    groupCounts: state.vault.groups.map((g) => ({
      groupName: g.name,
      count: countMap.get(g.id) ?? 0,
    })),
    generatedAt: report.generatedAt,
  };
}

export function dispatchKeePassAuditOperation(
  reader: KeePassAuditStateReader,
  operation: string,
  inputJson: string,
  now: Date = new Date(),
): AuditHealthSummaryOutput {
  if (inputJson && inputJson.trim()) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(inputJson);
    } catch {
      throw new Error('KEEPASSXC_INVALID_INPUT');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('KEEPASSXC_INVALID_INPUT');
    }
  }

  if (operation === AUDIT_GET_HEALTH_SUMMARY_OP) {
    return selectPrivacySafeAuditHealthSummary(reader.readVaultState(), now);
  }

  throw new Error('KEEPASSXC_UNSUPPORTED_OPERATION');
}

/**
 * Resolves the integration provider directly from `scope.client.integration`
 * without importing runtime code from `@nimiplatform/sdk`.
 */
export function resolveKeePassIntegrationProvider(
  scope: NimiAppScope,
): NimiAppIntegrationProvider | null {
  const candidate = (
    scope.client as { integration?: Partial<NimiAppIntegrationProvider> }
  ).integration;
  if (
    candidate &&
    typeof candidate.registerProvider === 'function' &&
    typeof candidate.unregisterProvider === 'function' &&
    typeof candidate.pollProvider === 'function' &&
    typeof candidate.completeProvider === 'function'
  ) {
    return candidate as NimiAppIntegrationProvider;
  }
  return null;
}

/**
 * On-demand runtime check helper for integration setup, intentionally omitting `action`
 * (since `NimiRequireRuntimeAction` does not include an integration action).
 */
export async function requireKeePassIntegrationRuntime(options: {
  readonly silent?: boolean;
  readonly signal?: AbortSignal;
} = {}): Promise<NimiRequireRuntimeResult> {
  return requireNimiRuntime({
    feature: 'KeePassXC Audit Summary Integration',
    ...(options.silent !== undefined ? { silent: options.silent } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
  });
}

export async function serveKeePassAuditIntegrationScope(
  provider: NimiAppIntegrationProvider,
  reader: KeePassAuditStateReader,
  signal: AbortSignal,
): Promise<void> {
  const target = await provider.registerProvider({
    integrationId: KEEPASSXC_INTEGRATION_ID,
    displayName: KEEPASSXC_INTEGRATION_DISPLAY_NAME,
    skill:
      'Read privacy-safe aggregate KeePassXC vault security health metrics (score, weak/reused/missing-2FA/stale counts) with zero credentials or secrets exposed.',
    operations: [...KEEPASSXC_INTEGRATION_OPERATIONS],
  });

  try {
    while (!signal.aborted) {
      let batch;
      try {
        batch = await provider.pollProvider({ waitMs: 25_000 });
      } catch {
        if (signal.aborted) break;
        await new Promise((resolve) => setTimeout(resolve, 1500));
        continue;
      }

      for (const call of batch.calls) {
        if (signal.aborted) return;
        let resultJson = '';
        let errorCode = '';
        try {
          if (call.targetRef !== target.targetRef) {
            throw new Error('KEEPASSXC_TARGET_MISMATCH');
          }
          const payload = dispatchKeePassAuditOperation(
            reader,
            call.operation,
            call.inputJson,
          );
          resultJson = JSON.stringify(payload);
        } catch (cause) {
          resultJson = '';
          errorCode =
            cause instanceof Error && /^KEEPASSXC_[A-Z_]+$/u.test(cause.message)
              ? cause.message
              : 'KEEPASSXC_OPERATION_FAILED';
        }

        if (!signal.aborted) {
          await provider
            .completeProvider({
              callId: call.callId,
              resultJson,
              errorCode,
            })
            .catch(() => undefined);
        }
      }
    }
  } finally {
    await provider
      .unregisterProvider({ targetRef: target.targetRef })
      .catch(() => undefined);
  }
}

/**
 * Passively attaches to `<nimi-shell>` and registers `io.github.nimiplatform.keepassxc.audit.v1`
 * whenever a connected Runtime scope provides `scope.client.integration`.
 */
export function attachKeePassAuditIntegrationProvider(
  options: {
    readonly shell?: NimiShellElement | null;
    readonly reader?: KeePassAuditStateReader;
  } = {},
): () => void {
  const reader: KeePassAuditStateReader = options.reader ?? {
    readVaultState: () => loadPersistedVaultState(),
  };

  let disposed = false;
  let activeController: AbortController | null = null;
  let activeScopeRef: NimiAppScope | null = null;
  let boundShell: NimiShellElement | null = null;

  const stopCurrent = (): void => {
    activeController?.abort();
    activeController = null;
    activeScopeRef = null;
  };

  const startForScope = (scope: NimiAppScope | null | undefined): void => {
    if (disposed) return;
    if (!scope || scope.signal.aborted) {
      stopCurrent();
      return;
    }
    if (activeScopeRef === scope) return;
    stopCurrent();

    const provider = resolveKeePassIntegrationProvider(scope);
    if (!provider) return;

    const controller = new AbortController();
    activeController = controller;
    activeScopeRef = scope;

    const onScopeAbort = () => controller.abort();
    scope.signal.addEventListener('abort', onScopeAbort, { once: true });

    void serveKeePassAuditIntegrationScope(provider, reader, controller.signal)
      .catch(() => {
        // Provider unavailable or integration.provide not active on this session.
      })
      .finally(() => {
        scope.signal.removeEventListener('abort', onScopeAbort);
        if (activeController === controller) {
          activeController = null;
          activeScopeRef = null;
        }
      });
  };

  const onScopeChange = (event: Event): void => {
    const detail = (event as CustomEvent<{ scope?: NimiAppScope | null }>).detail;
    startForScope(detail?.scope ?? null);
  };

  const onDisconnected = (): void => {
    stopCurrent();
  };

  const onRevoked = (): void => {
    stopCurrent();
  };

  const bind = (shell: NimiShellElement): void => {
    if (disposed || boundShell === shell) return;
    boundShell = shell;
    shell.addEventListener('nimi:scope-change', onScopeChange);
    shell.addEventListener('nimi:disconnected', onDisconnected);
    shell.addEventListener('nimi:revoked', onRevoked);
    startForScope(shell.scope);
  };

  const immediate = options.shell ?? getNimiShell();
  if (immediate) {
    bind(immediate);
  } else if (typeof document !== 'undefined') {
    void waitForNimiShell({ timeoutMs: 15_000 })
      .then((shell) => bind(shell))
      .catch(() => undefined);
  }

  return () => {
    disposed = true;
    stopCurrent();
    if (boundShell) {
      boundShell.removeEventListener('nimi:scope-change', onScopeChange);
      boundShell.removeEventListener('nimi:disconnected', onDisconnected);
      boundShell.removeEventListener('nimi:revoked', onRevoked);
      boundShell = null;
    }
  };
}
