import { describe, expect, it, vi } from 'vitest';
import type { NimiAppIntegrationProvider } from '@nimiplatform/sdk/app';
import { encryptVault } from '@/core/crypto';
import { createDemoVault } from '@/core/seed';
import {
  AUDIT_GET_HEALTH_SUMMARY_OP,
  dispatchKeePassAuditOperation,
  KEEPASSXC_INTEGRATION_ID,
  KEEPASSXC_INTEGRATION_OPERATIONS,
  selectPrivacySafeAuditHealthSummary,
  serveKeePassAuditIntegrationScope,
} from './audit-provider';

describe('io.github.nimiplatform.keepassxc.audit.v1 Integration Provider', () => {
  it('declares strictly read-only audit.get_health_summary with retryPolicy none and supportsCancel false', () => {
    expect(KEEPASSXC_INTEGRATION_ID).toBe('io.github.nimiplatform.keepassxc.audit.v1');
    expect(KEEPASSXC_INTEGRATION_OPERATIONS).toHaveLength(1);
    const op = KEEPASSXC_INTEGRATION_OPERATIONS[0]!;
    expect(op.name).toBe(AUDIT_GET_HEALTH_SUMMARY_OP);
    expect(op.effect).toBe('read');
    expect(op.retryPolicy).toBe('none');
    expect(op.supportsCancel).toBe(false);
  });

  it('returns ONLY aggregate counts with zero credentials, titles, usernames, or secrets', () => {
    const now = new Date('2026-06-01T12:00:00.000Z');
    const vault = createDemoVault(now);
    const summary = selectPrivacySafeAuditHealthSummary(
      { vault, lockedEnvelope: null },
      now,
    );

    expect(summary.vaultLocked).toBe(false);
    expect(summary.totalEntries).toBe(12);
    expect(summary.healthScore).toBeTypeOf('number');
    expect(summary.weakPasswordCount).toBeGreaterThanOrEqual(2);
    expect(summary.reusedPasswordCount).toBe(2);
    expect(summary.missingTotpCount).toBeGreaterThanOrEqual(3);
    expect(summary.groupCounts).toHaveLength(6);

    const serialized = JSON.stringify(summary);
    for (const entry of vault.entries) {
      expect(serialized).not.toContain(entry.password);
      expect(serialized).not.toContain(entry.title);
      expect(serialized).not.toContain(entry.username);
      if (entry.totpSecret) {
        expect(serialized).not.toContain(entry.totpSecret);
      }
    }
  });

  it('handles locked vault state safely without leaking sensitive metrics', async () => {
    const vault = createDemoVault();
    const envelope = await encryptVault(vault, 'LockKey#2026', { iterations: 20_000 });
    const summary = selectPrivacySafeAuditHealthSummary({
      vault: null,
      lockedEnvelope: envelope,
    });

    expect(summary.vaultLocked).toBe(true);
    expect(summary.vaultName).toBe('Personal Sovereign Vault');
    expect(summary.totalEntries).toBe(12);
    expect(summary.healthScore).toBeNull();
    expect(summary.averageEntropyBits).toBeNull();
  });

  it('rejects unsupported operations and malformed JSON inputs', () => {
    const reader = {
      readVaultState: () => ({ vault: createDemoVault(), lockedEnvelope: null }),
    };

    expect(() =>
      dispatchKeePassAuditOperation(reader, 'vault.dump_passwords', '{}'),
    ).toThrow('KEEPASSXC_UNSUPPORTED_OPERATION');

    expect(() =>
      dispatchKeePassAuditOperation(reader, AUDIT_GET_HEALTH_SUMMARY_OP, '{bad-json'),
    ).toThrow('KEEPASSXC_INVALID_INPUT');
  });

  it('registers, polls, completes audit.get_health_summary, and unregisters cleanly', async () => {
    const controller = new AbortController();
    const vault = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));

    let pollCount = 0;
    const registerProvider = vi.fn().mockResolvedValue({ targetRef: 'target-kpxc-1' });
    const completeProvider = vi.fn().mockImplementation(async () => {
      controller.abort();
    });
    const unregisterProvider = vi.fn().mockResolvedValue(undefined);
    const pollProvider = vi.fn().mockImplementation(async () => {
      pollCount += 1;
      if (pollCount === 1) {
        return {
          calls: [
            {
              callId: 'call-1',
              targetRef: 'target-kpxc-1',
              operation: AUDIT_GET_HEALTH_SUMMARY_OP,
              inputJson: '{}',
            },
          ],
        };
      }
      return { calls: [] };
    });

    const mockProvider: NimiAppIntegrationProvider = {
      registerProvider,
      unregisterProvider,
      pollProvider,
      completeProvider,
    } as unknown as NimiAppIntegrationProvider;

    await serveKeePassAuditIntegrationScope(
      mockProvider,
      { readVaultState: () => ({ vault, lockedEnvelope: null }) },
      controller.signal,
    );

    expect(registerProvider).toHaveBeenCalledWith(
      expect.objectContaining({
        integrationId: KEEPASSXC_INTEGRATION_ID,
      }),
    );
    expect(completeProvider).toHaveBeenCalledTimes(1);
    const completedArg = completeProvider.mock.calls[0]![0] as {
      callId: string;
      resultJson: string;
      errorCode: string;
    };
    expect(completedArg.callId).toBe('call-1');
    expect(completedArg.errorCode).toBe('');
    const parsedResult = JSON.parse(completedArg.resultJson) as {
      totalEntries: number;
      healthScore: number;
    };
    expect(parsedResult.totalEntries).toBe(12);
    expect(parsedResult.healthScore).toBeGreaterThan(0);
    expect(unregisterProvider).toHaveBeenCalledWith({ targetRef: 'target-kpxc-1' });
  });
});
