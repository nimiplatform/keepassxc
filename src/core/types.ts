export type EntryType = 'login' | 'ssh' | 'passkey' | 'banking' | 'note';

export type GroupIconId =
  | 'folder'
  | 'mail'
  | 'landmark'
  | 'code'
  | 'terminal'
  | 'key-round'
  | 'shield';

export interface VaultGroup {
  readonly id: string;
  readonly name: string;
  readonly icon: GroupIconId;
  readonly description: string;
}

export interface VaultCustomField {
  readonly key: string;
  readonly value: string;
  readonly protected?: boolean;
}

export interface VaultEntry {
  readonly id: string;
  readonly groupId: string;
  readonly title: string;
  readonly username: string;
  readonly password: string;
  readonly url: string;
  readonly notes: string;
  readonly totpSecret?: string;
  readonly tags: readonly string[];
  readonly favorite?: boolean;
  readonly entryType: EntryType;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly passwordChangedAt: string;
  readonly customFields?: readonly VaultCustomField[];
}

export interface VaultDatabase {
  readonly version: 1;
  readonly name: string;
  readonly description: string;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly groups: readonly VaultGroup[];
  readonly entries: readonly VaultEntry[];
}

export interface EncryptedVaultEnvelope {
  readonly format: 'keepassxc-nimi-v1';
  readonly kdf: 'PBKDF2-SHA256';
  readonly iterations: number;
  readonly cipher: 'AES-256-GCM';
  readonly saltBase64: string;
  readonly ivBase64: string;
  readonly ciphertextBase64: string;
  readonly vaultName: string;
  readonly entryCount: number;
  readonly exportedAt: string;
}

export type PasswordStrengthLevel =
  | 'critical'
  | 'weak'
  | 'fair'
  | 'strong'
  | 'excellent';

export interface PasswordStrengthMetrics {
  readonly entropyBits: number;
  readonly shannonBits: number;
  readonly poolBits: number;
  readonly length: number;
  readonly poolSize: number;
  readonly strength: PasswordStrengthLevel;
  readonly crackTimeLabel: string;
}

export interface PasswordGeneratorOptions {
  readonly length: number;
  readonly uppercase: boolean;
  readonly lowercase: boolean;
  readonly digits: boolean;
  readonly symbols: boolean;
  readonly excludeAmbiguous: boolean;
}

export interface PassphraseGeneratorOptions {
  readonly wordCount: number;
  readonly separator: '-' | '.' | '_' | ' ';
  readonly capitalize: boolean;
  readonly appendNumber: boolean;
}

export interface TotpResult {
  readonly code: string;
  readonly formattedCode: string;
  readonly periodSeconds: number;
  readonly remainingSeconds: number;
  readonly progressRatio: number;
}

export type SecurityIssueCode =
  | 'weak-password'
  | 'reused-password'
  | 'missing-totp'
  | 'stale-password';

export interface EntrySecurityReport {
  readonly entryId: string;
  readonly title: string;
  readonly groupId: string;
  readonly groupName: string;
  readonly entryType: EntryType;
  readonly entropyBits: number;
  readonly strength: PasswordStrengthLevel;
  readonly ageDays: number;
  readonly reuseCount: number;
  readonly reuseClusterId: string | null;
  readonly hasTotp: boolean;
  readonly totpRecommended: boolean;
  readonly issues: readonly SecurityIssueCode[];
}

export interface ReusedPasswordCluster {
  readonly clusterId: string;
  readonly entryIds: readonly string[];
  readonly entryTitles: readonly string[];
  readonly count: number;
}

export type HealthGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';

export interface VaultHealthReport {
  readonly score: number;
  readonly grade: HealthGrade;
  readonly totalEntries: number;
  readonly auditedCredentialEntries: number;
  readonly weakEntries: readonly EntrySecurityReport[];
  readonly reusedGroups: readonly ReusedPasswordCluster[];
  readonly reusedEntryCount: number;
  readonly missingTotpEntries: readonly EntrySecurityReport[];
  readonly staleEntries: readonly EntrySecurityReport[];
  readonly strongEntriesCount: number;
  readonly averageEntropyBits: number;
  readonly entryReports: readonly EntrySecurityReport[];
  readonly generatedAt: string;
}

/**
 * Strictly redacted metadata snapshot safe for strictly local on-device LLM reasoning.
 * Contains ZERO raw passwords, ZERO TOTP secrets, ZERO usernames, ZERO URLs, ZERO notes.
 */
export interface SanitizedEntryAuditMetadata {
  readonly title: string;
  readonly groupName: string;
  readonly entryType: EntryType;
  readonly entropyBits: number;
  readonly strength: PasswordStrengthLevel;
  readonly ageDays: number;
  readonly reuseCount: number;
  readonly hasTotp: boolean;
  readonly issues: readonly SecurityIssueCode[];
}

export interface SanitizedVaultAuditSummary {
  readonly vaultName: string;
  readonly healthScore: number;
  readonly grade: HealthGrade;
  readonly totalEntries: number;
  readonly auditedCredentialEntries: number;
  readonly weakCount: number;
  readonly reusedCount: number;
  readonly reusedGroupCount: number;
  readonly missingTotpCount: number;
  readonly staleCount: number;
  readonly strongCount: number;
  readonly averageEntropyBits: number;
  readonly categoryCounts: readonly { readonly groupName: string; readonly count: number }[];
  readonly entries: readonly SanitizedEntryAuditMetadata[];
  readonly generatedAt: string;
}

export type ThemePreference = 'auto' | 'light' | 'dark';
