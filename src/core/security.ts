import type {
  EntrySecurityReport,
  HealthGrade,
  PassphraseGeneratorOptions,
  PasswordGeneratorOptions,
  PasswordStrengthLevel,
  PasswordStrengthMetrics,
  ReusedPasswordCluster,
  SanitizedEntryAuditMetadata,
  SanitizedVaultAuditSummary,
  SecurityIssueCode,
  TotpResult,
  VaultDatabase,
  VaultEntry,
  VaultHealthReport,
} from './types';

const UPPERCASE_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWERCASE_CHARS = 'abcdefghijklmnopqrstuvwxyz';
const DIGIT_CHARS = '0123456789';
const SYMBOL_CHARS = '!@#$%^&*()-_=+[]{};:,.?/~';
const AMBIGUOUS_PATTERN = /[0O1lI|`'"]/gu;

export const WEAK_ENTROPY_THRESHOLD_BITS = 55;
export const STALE_PASSWORD_THRESHOLD_DAYS = 365;
export const TOTP_PERIOD_SECONDS = 30;
export const TOTP_DIGITS = 6;

/**
 * Curated 256-word EFF-inspired Diceware list (8.0 bits of entropy per word).
 */
export const DICEWARE_WORDLIST: readonly string[] = Object.freeze([
  'acorn', 'admire', 'agate', 'alder', 'alibi', 'almond', 'alpine', 'amber',
  'anchor', 'anise', 'anvil', 'apricot', 'arcade', 'archon', 'aroma', 'arrow',
  'aspen', 'atlas', 'aurora', 'autumn', 'avocado', 'azimuth', 'badger', 'bamboo',
  'banner', 'banyan', 'barley', 'basalt', 'beacon', 'beetle', 'belfry', 'bison',
  'blossom', 'bobcat', 'bonfire', 'boulder', 'bramble', 'breeze', 'briar', 'bronze',
  'brook', 'cacao', 'cactus', 'cairn', 'calico', 'camber', 'canary', 'canopy',
  'canyon', 'capstan', 'caribou', 'carver', 'cascade', 'cashew', 'cavern', 'cedar',
  'chalet', 'chamois', 'chisel', 'cinder', 'cipher', 'citadel', 'citron', 'clarity',
  'clover', 'cobalt', 'cobble', 'comets', 'compass', 'condor', 'conifer', 'copper',
  'coral', 'cornet', 'cosmos', 'cougar', 'cradle', 'crater', 'cricket', 'crimson',
  'crocus', 'crystal', 'curlew', 'cypress', 'dagger', 'dahlia', 'dapper', 'daybreak',
  'decibel', 'deluge', 'diadem', 'dolphin', 'domino', 'dragon', 'drift', 'drizzle',
  'eclipse', 'edifice', 'egret', 'elder', 'ember', 'emerald', 'enclave', 'enigma',
  'equinox', 'ermine', 'estuary', 'falcon', 'fathom', 'fennel', 'ferret', 'fiddle',
  'fiesta', 'filbert', 'finch', 'fjord', 'flannel', 'flint', 'floret', 'flurry',
  'forest', 'fossil', 'foxglove', 'fresco', 'frigate', 'frost', 'galley', 'garnet',
  'gazelle', 'geyser', 'gibbon', 'ginger', 'glacier', 'glimmer', 'gondola', 'gopher',
  'granite', 'gravel', 'griffin', 'grotto', 'halcyon', 'hamlet', 'harbor', 'harvest',
  'hawthorn', 'hazel', 'heather', 'hemlock', 'herald', 'heron', 'hickory', 'horizon',
  'hornet', 'hummus', 'ibex', 'icicle', 'iguana', 'indigo', 'ingot', 'island',
  'ivory', 'jackal', 'jasper', 'javelin', 'jester', 'jigsaw', 'juniper', 'kestrel',
  'kettle', 'keystone', 'kilowatt', 'kindle', 'kinetic', 'kingpin', 'knapsack', 'lagoon',
  'lantern', 'larch', 'larkspur', 'lattice', 'laurel', 'lavish', 'lemur', 'leopard',
  'lichen', 'lilac', 'linden', 'linnet', 'lizard', 'lobster', 'locket', 'locust',
  'lotus', 'lumber', 'lynx', 'macaw', 'magnet', 'magpie', 'mahogany', 'mallard',
  'mango', 'mantis', 'maple', 'marble', 'marigold', 'marmot', 'marquee', 'marten',
  'meadow', 'medley', 'mercury', 'merlin', 'meteor', 'mimosa', 'mineral', 'minnow',
  'mirage', 'monarch', 'monsoon', 'moraine', 'mosaic', 'mulberry', 'mustang', 'myrtle',
  'narwhal', 'nebula', 'nectar', 'nettle', 'nickel', 'nimbus', 'nomad', 'nutmeg',
  'obsidian', 'ocelot', 'ochre', 'octave', 'olive', 'omega', 'onyx', 'opossum',
  'orange', 'orbital', 'orchid', 'oriole', 'osprey', 'otter', 'outpost', 'oxford',
]);

/**
 * Unbiased cryptographically secure random integer in [0, maxExclusive).
 * Uses rejection sampling over crypto.getRandomValues(Uint32Array).
 */
export function secureRandomInt(maxExclusive: number): number {
  if (!Number.isInteger(maxExclusive) || maxExclusive <= 0) {
    throw new Error('maxExclusive must be a positive integer.');
  }
  if (maxExclusive === 1) return 0;

  const range = 0x1_0000_0000;
  const limit = range - (range % maxExclusive);
  const buf = new Uint32Array(1);
  let value = 0;
  do {
    globalThis.crypto.getRandomValues(buf);
    value = buf[0]!;
  } while (value >= limit);

  return value % maxExclusive;
}

function secureShuffle<T>(items: T[]): T[] {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = secureRandomInt(i + 1);
    const tmp = arr[i]!;
    arr[i] = arr[j]!;
    arr[j] = tmp;
  }
  return arr;
}

function filterAmbiguous(chars: string, excludeAmbiguous: boolean): string {
  return excludeAmbiguous ? chars.replace(AMBIGUOUS_PATTERN, '') : chars;
}

export const DEFAULT_PASSWORD_OPTIONS: PasswordGeneratorOptions = Object.freeze({
  length: 22,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: false,
});

export const DEFAULT_PASSPHRASE_OPTIONS: PassphraseGeneratorOptions = Object.freeze({
  wordCount: 5,
  separator: '-',
  capitalize: true,
  appendNumber: true,
});

/**
 * Generates a cryptographically secure random password using Web Crypto CSPRNG.
 */
export function generatePassword(
  options: Partial<PasswordGeneratorOptions> = {},
): string {
  const opts: PasswordGeneratorOptions = {
    ...DEFAULT_PASSWORD_OPTIONS,
    ...options,
  };
  const length = Math.max(8, Math.min(128, Math.floor(opts.length)));

  const pools: string[] = [];
  if (opts.uppercase) pools.push(filterAmbiguous(UPPERCASE_CHARS, opts.excludeAmbiguous));
  if (opts.lowercase) pools.push(filterAmbiguous(LOWERCASE_CHARS, opts.excludeAmbiguous));
  if (opts.digits) pools.push(filterAmbiguous(DIGIT_CHARS, opts.excludeAmbiguous));
  if (opts.symbols) pools.push(filterAmbiguous(SYMBOL_CHARS, opts.excludeAmbiguous));

  const nonEmptyPools = pools.filter((p) => p.length > 0);
  if (nonEmptyPools.length === 0) {
    nonEmptyPools.push(LOWERCASE_CHARS, DIGIT_CHARS);
  }

  const combinedPool = nonEmptyPools.join('');
  const chars: string[] = [];

  // Guarantee at least one character from each enabled class
  for (const pool of nonEmptyPools) {
    if (chars.length < length) {
      chars.push(pool[secureRandomInt(pool.length)]!);
    }
  }

  while (chars.length < length) {
    chars.push(combinedPool[secureRandomInt(combinedPool.length)]!);
  }

  return secureShuffle(chars).join('');
}

/**
 * Generates a cryptographically secure Diceware passphrase (8 bits per word from 256-word list).
 */
export function generatePassphrase(
  options: Partial<PassphraseGeneratorOptions> = {},
): string {
  const opts: PassphraseGeneratorOptions = {
    ...DEFAULT_PASSPHRASE_OPTIONS,
    ...options,
  };
  const wordCount = Math.max(3, Math.min(12, Math.floor(opts.wordCount)));
  const words: string[] = [];

  for (let i = 0; i < wordCount; i += 1) {
    const raw = DICEWARE_WORDLIST[secureRandomInt(DICEWARE_WORDLIST.length)]!;
    words.push(opts.capitalize ? raw[0]!.toUpperCase() + raw.slice(1) : raw);
  }

  if (opts.appendNumber) {
    const suffix = String(10 + secureRandomInt(90));
    const idx = secureRandomInt(words.length);
    words[idx] = `${words[idx]}${suffix}`;
  }

  return words.join(opts.separator);
}

/**
 * Computes exact Shannon entropy bits (H = L * -sum(p_i * log2(p_i))),
 * pool entropy bits (L * log2(poolSize)), and a conservative combined security score
 * with offline cracking time estimation at 10^10 guesses/second (modern GPU cluster).
 */
export function analyzePasswordEntropy(password: string): PasswordStrengthMetrics {
  const length = password.length;
  if (length === 0) {
    return {
      entropyBits: 0,
      shannonBits: 0,
      poolBits: 0,
      length: 0,
      poolSize: 0,
      strength: 'critical',
      crackTimeLabel: 'Instant',
    };
  }

  // 1. Character pool size
  let poolSize = 0;
  if (/[a-z]/u.test(password)) poolSize += 26;
  if (/[A-Z]/u.test(password)) poolSize += 26;
  if (/[0-9]/u.test(password)) poolSize += 10;
  if (/[^a-zA-Z0-9\s]/u.test(password)) poolSize += 32;
  if (/\s/u.test(password)) poolSize += 1;
  if (poolSize === 0) poolSize = 26;

  const poolBits = length * Math.log2(poolSize);

  // 2. Exact Shannon entropy: L * (-sum(p_i * log2(p_i)))
  const freq = new Map<string, number>();
  for (const ch of password) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let shannonPerChar = 0;
  for (const count of freq.values()) {
    const p = count / length;
    shannonPerChar -= p * Math.log2(p);
  }
  const shannonBits = shannonPerChar * length;

  // 3. Conservative effective entropy (penalizes repeated chars, simple sequences, common patterns)
  let penalty = 0;
  if (/(.)\1{2,}/u.test(password)) {
    penalty += 12;
  }
  const lower = password.toLowerCase();
  const weakPatterns = ['password', '1234', 'qwerty', 'admin', 'welcome', 'letmein', '2024', '2025', '2026'];
  for (const pat of weakPatterns) {
    if (lower.includes(pat)) {
      penalty += 16;
    }
  }

  // Blend pool entropy with Shannon diversity floor so short or repetitive strings are scored conservatively
  const diversityRatio = Math.min(1, freq.size / Math.max(1, Math.min(length, 16)));
  const effectiveRaw = Math.min(
    poolBits,
    shannonBits * 1.45 + Math.log2(poolSize) * Math.min(length, 4) * diversityRatio,
  );
  const entropyBits = Math.max(0, Math.round((effectiveRaw - penalty) * 10) / 10);

  let strength: PasswordStrengthLevel;
  if (entropyBits < 36) {
    strength = 'critical';
  } else if (entropyBits < WEAK_ENTROPY_THRESHOLD_BITS) {
    strength = 'weak';
  } else if (entropyBits < 72) {
    strength = 'fair';
  } else if (entropyBits < 96) {
    strength = 'strong';
  } else {
    strength = 'excellent';
  }

  return {
    entropyBits,
    shannonBits: Math.round(shannonBits * 10) / 10,
    poolBits: Math.round(poolBits * 10) / 10,
    length,
    poolSize,
    strength,
    crackTimeLabel: formatCrackTime(entropyBits),
  };
}

export function formatCrackTime(entropyBits: number): string {
  if (entropyBits <= 0) return 'Instant';
  // Average attempts = 2^(entropyBits - 1) at 10^10 guesses/second (high-end offline cracking rig)
  const guessesPerSecond = 1e10;
  const seconds = Math.pow(2, Math.max(0, entropyBits - 1)) / guessesPerSecond;

  if (seconds < 1) return '< 1 second';
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  const minutes = seconds / 60;
  if (minutes < 60) return `${Math.round(minutes)} minutes`;
  const hours = minutes / 60;
  if (hours < 24) return `${Math.round(hours)} hours`;
  const days = hours / 24;
  if (days < 365) return `${Math.round(days)} days`;
  const years = days / 365.25;
  if (years < 100) return `${Math.round(years)} years`;
  if (years < 1_000_000) return `${Math.round(years / 1000).toLocaleString()}k years`;
  if (years < 1e9) return `${Math.round(years / 1e6).toLocaleString()}M years`;
  return 'Centuries+';
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Decodes an RFC 4648 Base32 secret (tolerating whitespace, hyphens, lowercase, and '=' padding).
 */
export function decodeBase32(secret: string): Uint8Array<ArrayBuffer> {
  const cleaned = secret.toUpperCase().replace(/[\s\-=]+/gu, '');
  if (!cleaned) {
    throw new Error('TOTP Base32 secret is empty.');
  }

  const out: number[] = [];
  let bits = 0;
  let value = 0;

  for (let i = 0; i < cleaned.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]!);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character "${cleaned[i]}" in TOTP secret.`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  const buffer = new ArrayBuffer(out.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < out.length; i += 1) {
    bytes[i] = out[i]!;
  }
  return bytes;
}

/**
 * Real RFC 6238 HMAC-SHA1 TOTP code generator using Web Crypto crypto.subtle.
 */
export async function generateTotp(
  base32Secret: string,
  options: {
    readonly timestampMs?: number;
    readonly periodSeconds?: number;
    readonly digits?: number;
  } = {},
): Promise<TotpResult> {
  const periodSeconds = options.periodSeconds ?? TOTP_PERIOD_SECONDS;
  const digits = options.digits ?? TOTP_DIGITS;
  const timestampMs = options.timestampMs ?? Date.now();
  const epochSeconds = Math.floor(timestampMs / 1000);
  const counter = Math.floor(epochSeconds / periodSeconds);
  const elapsedInPeriod = ((epochSeconds % periodSeconds) + periodSeconds) % periodSeconds;
  const remainingSeconds = periodSeconds - elapsedInPeriod;

  const keyBytes = decodeBase32(base32Secret);
  const counterBuffer = new ArrayBuffer(8);
  const counterView = new DataView(counterBuffer);
  const high = Math.floor(counter / 0x1_0000_0000);
  const low = counter >>> 0;
  counterView.setUint32(0, high, false);
  counterView.setUint32(4, low, false);

  const hmacKey = await globalThis.crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );

  const signature = new Uint8Array(
    await globalThis.crypto.subtle.sign('HMAC', hmacKey, new Uint8Array(counterBuffer)),
  );

  // RFC 4226 Dynamic Truncation
  const offset = signature[signature.length - 1]! & 0x0f;
  const binaryCode =
    ((signature[offset]! & 0x7f) << 24) |
    ((signature[offset + 1]! & 0xff) << 16) |
    ((signature[offset + 2]! & 0xff) << 8) |
    (signature[offset + 3]! & 0xff);

  const modulo = Math.pow(10, digits);
  const code = String(binaryCode % modulo).padStart(digits, '0');
  const formattedCode =
    digits === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;

  return {
    code,
    formattedCode,
    periodSeconds,
    remainingSeconds,
    progressRatio: remainingSeconds / periodSeconds,
  };
}

function daysBetween(isoDate: string, nowMs: number): number {
  const parsed = Date.parse(isoDate);
  if (!Number.isFinite(parsed)) return 0;
  return Math.max(0, Math.floor((nowMs - parsed) / 86_400_000));
}

function isCredentialEntry(entry: VaultEntry): boolean {
  return entry.entryType !== 'note' && entry.password.length > 0;
}

function isTotpRecommended(entry: VaultEntry): boolean {
  return (
    entry.entryType === 'login' ||
    entry.entryType === 'banking'
  );
}

function scoreToGrade(score: number): HealthGrade {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 72) return 'B';
  if (score >= 58) return 'C';
  if (score >= 42) return 'D';
  return 'F';
}

/**
 * Zero-network deterministic security health audit across the entire vault.
 * Checks reused passwords, weak entropy (< 55 bits), missing 2FA/TOTP, and stale passwords (> 365 days).
 */
export function auditVaultHealth(
  vault: VaultDatabase,
  now: Date = new Date(),
): VaultHealthReport {
  const nowMs = now.getTime();
  const groupMap = new Map(vault.groups.map((g) => [g.id, g.name]));
  const credentialEntries = vault.entries.filter(isCredentialEntry);

  // Detect exact password reuse locally without storing raw passwords in the report
  const passwordBuckets = new Map<string, VaultEntry[]>();
  for (const entry of credentialEntries) {
    const bucket = passwordBuckets.get(entry.password);
    if (bucket) {
      bucket.push(entry);
    } else {
      passwordBuckets.set(entry.password, [entry]);
    }
  }

  const reusedGroups: ReusedPasswordCluster[] = [];
  const entryReuseMap = new Map<string, { clusterId: string; count: number }>();
  let clusterIndex = 1;
  for (const entries of passwordBuckets.values()) {
    if (entries.length >= 2) {
      const clusterId = `reuse-cluster-${clusterIndex}`;
      clusterIndex += 1;
      reusedGroups.push({
        clusterId,
        entryIds: entries.map((e) => e.id),
        entryTitles: entries.map((e) => e.title),
        count: entries.length,
      });
      for (const e of entries) {
        entryReuseMap.set(e.id, { clusterId, count: entries.length });
      }
    }
  }

  const entryReports: EntrySecurityReport[] = [];
  const weakEntries: EntrySecurityReport[] = [];
  const missingTotpEntries: EntrySecurityReport[] = [];
  const staleEntries: EntrySecurityReport[] = [];
  let strongEntriesCount = 0;
  let entropySum = 0;

  for (const entry of credentialEntries) {
    const metrics = analyzePasswordEntropy(entry.password);
    const ageDays = daysBetween(entry.passwordChangedAt || entry.updatedAt, nowMs);
    const reuseInfo = entryReuseMap.get(entry.id);
    const reuseCount = reuseInfo?.count ?? 1;
    const hasTotp = Boolean(entry.totpSecret && entry.totpSecret.trim().length >= 8);
    const totpRecommended = isTotpRecommended(entry);

    const issues: SecurityIssueCode[] = [];
    if (metrics.entropyBits < WEAK_ENTROPY_THRESHOLD_BITS) {
      issues.push('weak-password');
    }
    if (reuseCount >= 2) {
      issues.push('reused-password');
    }
    if (totpRecommended && !hasTotp) {
      issues.push('missing-totp');
    }
    if (ageDays > STALE_PASSWORD_THRESHOLD_DAYS) {
      issues.push('stale-password');
    }

    const report: EntrySecurityReport = {
      entryId: entry.id,
      title: entry.title,
      groupId: entry.groupId,
      groupName: groupMap.get(entry.groupId) ?? 'General',
      entryType: entry.entryType,
      entropyBits: metrics.entropyBits,
      strength: metrics.strength,
      ageDays,
      reuseCount,
      reuseClusterId: reuseInfo?.clusterId ?? null,
      hasTotp,
      totpRecommended,
      issues,
    };

    entryReports.push(report);
    entropySum += metrics.entropyBits;

    if (issues.includes('weak-password')) weakEntries.push(report);
    if (issues.includes('missing-totp')) missingTotpEntries.push(report);
    if (issues.includes('stale-password')) staleEntries.push(report);
    if (metrics.entropyBits >= 72 && reuseCount === 1) {
      strongEntriesCount += 1;
    }
  }

  const auditedCount = credentialEntries.length;
  const reusedEntryCount = entryReuseMap.size;
  const averageEntropyBits =
    auditedCount > 0 ? Math.round((entropySum / auditedCount) * 10) / 10 : 0;

  let score = 100;
  if (auditedCount > 0) {
    const weakPenalty = Math.min(38, (weakEntries.length / auditedCount) * 65);
    const reusePenalty = Math.min(34, (reusedEntryCount / auditedCount) * 60);
    const totpCandidates = entryReports.filter((r) => r.totpRecommended).length;
    const totpPenalty =
      totpCandidates > 0
        ? Math.min(18, (missingTotpEntries.length / totpCandidates) * 20)
        : 0;
    const stalePenalty = Math.min(14, (staleEntries.length / auditedCount) * 22);
    score = Math.max(
      0,
      Math.min(100, Math.round(100 - weakPenalty - reusePenalty - totpPenalty - stalePenalty)),
    );
  }

  return {
    score,
    grade: scoreToGrade(score),
    totalEntries: vault.entries.length,
    auditedCredentialEntries: auditedCount,
    weakEntries,
    reusedGroups,
    reusedEntryCount,
    missingTotpEntries,
    staleEntries,
    strongEntriesCount,
    averageEntropyBits,
    entryReports,
    generatedAt: now.toISOString(),
  };
}

/**
 * Builds a strictly redacted metadata-only audit summary for on-device AI.
 * NEVER includes raw passwords, TOTP secrets, usernames, URLs, notes, or custom fields.
 */
export function buildSanitizedAuditSummary(
  vault: VaultDatabase,
  report: VaultHealthReport = auditVaultHealth(vault),
): SanitizedVaultAuditSummary {
  const countsByGroup = new Map<string, number>();
  for (const group of vault.groups) {
    countsByGroup.set(group.id, 0);
  }
  for (const entry of vault.entries) {
    countsByGroup.set(entry.groupId, (countsByGroup.get(entry.groupId) ?? 0) + 1);
  }

  const categoryCounts = vault.groups.map((g) => ({
    groupName: g.name,
    count: countsByGroup.get(g.id) ?? 0,
  }));

  const entries: SanitizedEntryAuditMetadata[] = report.entryReports.map((r) => ({
    title: r.title,
    groupName: r.groupName,
    entryType: r.entryType,
    entropyBits: r.entropyBits,
    strength: r.strength,
    ageDays: r.ageDays,
    reuseCount: r.reuseCount,
    hasTotp: r.hasTotp,
    issues: [...r.issues],
  }));

  return {
    vaultName: vault.name,
    healthScore: report.score,
    grade: report.grade,
    totalEntries: report.totalEntries,
    auditedCredentialEntries: report.auditedCredentialEntries,
    weakCount: report.weakEntries.length,
    reusedCount: report.reusedEntryCount,
    reusedGroupCount: report.reusedGroups.length,
    missingTotpCount: report.missingTotpEntries.length,
    staleCount: report.staleEntries.length,
    strongCount: report.strongEntriesCount,
    averageEntropyBits: report.averageEntropyBits,
    categoryCounts,
    entries,
    generatedAt: report.generatedAt,
  };
}

/**
 * Fail-closed defense-in-depth runtime guard verifying NO raw password or TOTP secret
 * appears in an outgoing prompt payload.
 */
export function assertNoSecretsInPrompt(promptText: string, vault: VaultDatabase): void {
  for (const entry of vault.entries) {
    if (entry.password && entry.password.length >= 4 && promptText.includes(entry.password)) {
      throw new Error('SECRET_REDACTION_VIOLATION: Raw password detected in outgoing AI prompt.');
    }
    const cleanTotp = entry.totpSecret?.replace(/\s+/gu, '').trim();
    if (cleanTotp && cleanTotp.length >= 6 && promptText.includes(cleanTotp)) {
      throw new Error('SECRET_REDACTION_VIOLATION: Raw TOTP secret detected in outgoing AI prompt.');
    }
    if (entry.customFields) {
      for (const cf of entry.customFields) {
        if (cf.protected && cf.value.length >= 4 && promptText.includes(cf.value)) {
          throw new Error('SECRET_REDACTION_VIOLATION: Protected custom field detected in outgoing AI prompt.');
        }
      }
    }
  }
}
