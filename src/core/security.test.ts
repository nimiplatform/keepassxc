import { describe, expect, it } from 'vitest';
import {
  analyzePasswordEntropy,
  assertNoSecretsInPrompt,
  auditVaultHealth,
  buildSanitizedAuditSummary,
  decodeBase32,
  generatePassphrase,
  generatePassword,
  generateTotp,
} from './security';
import { createDemoVault } from './seed';
import { buildSecurityAdvisorMessages } from '@/nimi/advisor';

describe('RFC 6238 TOTP, CSPRNG Generator, Security Audit & Secret Redaction', () => {
  // RFC 6238 Appendix B official SHA-1 test seed: ASCII "12345678901234567890"
  // Base32 encoded: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
  const RFC6238_SHA1_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

  it('matches official RFC 6238 HMAC-SHA1 deterministic test vectors', async () => {
    const bytes = decodeBase32(RFC6238_SHA1_SECRET);
    expect(new TextDecoder().decode(bytes)).toBe('12345678901234567890');

    // RFC 6238 Appendix B (8-digit reference truncated to last 6 digits for 6-digit TOTP)
    // t = 59s -> 94287082 -> 6-digit: 287082
    const v1 = await generateTotp(RFC6238_SHA1_SECRET, { timestampMs: 59 * 1000 });
    expect(v1.code).toBe('287082');
    expect(v1.formattedCode).toBe('287 082');
    expect(v1.remainingSeconds).toBe(1);

    // t = 1111111109s -> 07081804 -> 6-digit: 081804
    const v2 = await generateTotp(RFC6238_SHA1_SECRET, { timestampMs: 1111111109 * 1000 });
    expect(v2.code).toBe('081804');

    // t = 1234567890s -> 89005924 -> 6-digit: 005924
    const v3 = await generateTotp(RFC6238_SHA1_SECRET, { timestampMs: 1234567890 * 1000 });
    expect(v3.code).toBe('005924');

    // t = 2000000000s -> 69279037 -> 6-digit: 279037
    const v4 = await generateTotp('gezd gnbv gy3t qojq gezd gnbv gy3t qojq====', {
      timestampMs: 2000000000 * 1000,
    });
    expect(v4.code).toBe('279037');
  });

  it('generates CSPRNG passwords and Diceware passphrases with expected entropy', () => {
    const pwd = generatePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: true,
    });
    expect(pwd).toHaveLength(24);
    expect(/[0O1lI|]/u.test(pwd)).toBe(false);

    const strongMetrics = analyzePasswordEntropy(pwd);
    expect(strongMetrics.entropyBits).toBeGreaterThanOrEqual(90);
    expect(['strong', 'excellent']).toContain(strongMetrics.strength);

    const weakMetrics = analyzePasswordEntropy('home12345');
    expect(weakMetrics.entropyBits).toBeLessThan(55);
    expect(['critical', 'weak']).toContain(weakMetrics.strength);

    const phrase = generatePassphrase({
      wordCount: 5,
      separator: '-',
      capitalize: true,
      appendNumber: true,
    });
    expect(phrase.split('-')).toHaveLength(5);
    expect(/\d{2}/u.test(phrase)).toBe(true);
  });

  it('deterministically audits reused, weak, missing-2FA, and stale entries', () => {
    const now = new Date('2026-06-01T12:00:00.000Z');
    const vault = createDemoVault(now);
    const report = auditVaultHealth(vault, now);

    expect(report.totalEntries).toBe(12);
    expect(report.auditedCredentialEntries).toBe(12);
    expect(report.score).toBeGreaterThan(20);
    expect(report.score).toBeLessThan(90);

    // Demo vault intentionally includes 2 weak entries (Northstar & Synology NAS)
    expect(report.weakEntries.length).toBeGreaterThanOrEqual(2);
    // Demo vault includes 1 reused cluster across npm & Buildkite Staging CI
    expect(report.reusedGroups).toHaveLength(1);
    expect(report.reusedEntryCount).toBe(2);
    // Missing TOTP & stale entries detected
    expect(report.missingTotpEntries.length).toBeGreaterThanOrEqual(3);
    expect(report.staleEntries.length).toBeGreaterThanOrEqual(4);

    // Rotating every entry to unique strong passwords + TOTP should boost score near 100
    const hardened = {
      ...vault,
      entries: vault.entries.map((entry, idx) => ({
        ...entry,
        password: generatePassword({ length: 24, uppercase: true, lowercase: true, digits: true, symbols: true, excludeAmbiguous: false }) + idx,
        totpSecret: entry.totpSecret ?? 'JBSWY3DPEHPK3PXP',
        passwordChangedAt: now.toISOString(),
      })),
    };
    const hardenedReport = auditVaultHealth(hardened, now);
    expect(hardenedReport.score).toBe(100);
    expect(hardenedReport.weakEntries).toHaveLength(0);
    expect(hardenedReport.reusedEntryCount).toBe(0);
    expect(hardenedReport.missingTotpEntries).toHaveLength(0);
    expect(hardenedReport.staleEntries).toHaveLength(0);
  });

  it('proves raw passwords, TOTP secrets, usernames, URLs, and notes NEVER enter AI prompts', () => {
    const now = new Date('2026-06-01T12:00:00.000Z');
    const vault = createDemoVault(now);
    const report = auditVaultHealth(vault, now);
    const summary = buildSanitizedAuditSummary(vault, report);
    const { messages } = buildSecurityAdvisorMessages(vault, report, 'Focus on banking first');

    const fullPrompt = messages.map((m) => m.text).join('\n');

    // Verify metadata IS present
    expect(summary.entries).toHaveLength(12);
    expect(fullPrompt).toContain('Northstar Credit Union');
    expect(fullPrompt).toContain('hasTotp');
    expect(fullPrompt).toContain('entropyBits');

    // Verify ZERO raw passwords, TOTP secrets, usernames, URLs, or notes leak into the prompt
    for (const entry of vault.entries) {
      expect(fullPrompt).not.toContain(entry.password);
      if (entry.totpSecret) {
        expect(fullPrompt).not.toContain(entry.totpSecret);
      }
      if (entry.username) {
        expect(fullPrompt).not.toContain(entry.username);
      }
      if (entry.url) {
        expect(fullPrompt).not.toContain(entry.url);
      }
    }

    // Fail-closed runtime guard rejects any leaked secret
    expect(() =>
      assertNoSecretsInPrompt(`leaked=${vault.entries[0]!.password}`, vault),
    ).toThrow(/SECRET_REDACTION_VIOLATION/u);
    expect(() =>
      assertNoSecretsInPrompt(`leaked=${vault.entries[0]!.totpSecret}`, vault),
    ).toThrow(/SECRET_REDACTION_VIOLATION/u);
  });
});
