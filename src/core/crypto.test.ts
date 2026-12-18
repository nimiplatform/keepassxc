import { describe, expect, it } from 'vitest';
import {
  DEFAULT_PBKDF2_ITERATIONS,
  decryptVault,
  encryptVault,
  isEncryptedVaultEnvelope,
  VAULT_CIPHER_ALGORITHM,
  VAULT_ENVELOPE_FORMAT,
  VAULT_KDF_ALGORITHM,
  VaultCryptoError,
} from './crypto';
import {
  exportVaultToEncryptedKpxcJson,
  exportVaultToKeePassCsv,
  importEncryptedKpxcJson,
  importVaultFromKeePassCsv,
} from './portability';
import { createDemoVault } from './seed';

describe('Web Crypto AES-256-GCM + PBKDF2-SHA256 Vault Encryption', () => {
  it('encrypts and decrypts the full demo vault with 210,000 PBKDF2-SHA256 iterations', async () => {
    const vault = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const passphrase = 'Correct-Horse-Emerald-Vault-94!';

    const envelope = await encryptVault(vault, passphrase);

    expect(isEncryptedVaultEnvelope(envelope)).toBe(true);
    expect(envelope.format).toBe(VAULT_ENVELOPE_FORMAT);
    expect(envelope.kdf).toBe(VAULT_KDF_ALGORITHM);
    expect(envelope.cipher).toBe(VAULT_CIPHER_ALGORITHM);
    expect(envelope.iterations).toBe(DEFAULT_PBKDF2_ITERATIONS);
    expect(envelope.entryCount).toBe(12);
    expect(envelope.ciphertextBase64).not.toContain('Proton Mail');
    expect(envelope.ciphertextBase64).not.toContain(vault.entries[0]!.password);

    const decrypted = await decryptVault(envelope, passphrase);
    expect(decrypted.name).toBe(vault.name);
    expect(decrypted.entries).toHaveLength(12);
    expect(decrypted.entries[0]!.password).toBe(vault.entries[0]!.password);
    expect(decrypted.entries[0]!.totpSecret).toBe(vault.entries[0]!.totpSecret);
  });

  it('produces fresh random salt and IV on every encryption call', async () => {
    const vault = createDemoVault();
    const env1 = await encryptVault(vault, 'same-passphrase-123', { iterations: 20_000 });
    const env2 = await encryptVault(vault, 'same-passphrase-123', { iterations: 20_000 });

    expect(env1.saltBase64).not.toBe(env2.saltBase64);
    expect(env1.ivBase64).not.toBe(env2.ivBase64);
    expect(env1.ciphertextBase64).not.toBe(env2.ciphertextBase64);
  });

  it('rejects wrong master passphrase with WRONG_PASSPHRASE_OR_CORRUPTED', async () => {
    const vault = createDemoVault();
    const envelope = await encryptVault(vault, 'RightMasterPass#2026', { iterations: 20_000 });

    await expect(decryptVault(envelope, 'WrongMasterPass#2026')).rejects.toMatchObject({
      name: 'VaultCryptoError',
      code: 'WRONG_PASSPHRASE_OR_CORRUPTED',
    });
  });

  it('rejects tampered ciphertext via AES-GCM authentication tag verification', async () => {
    const vault = createDemoVault();
    const envelope = await encryptVault(vault, 'IntegrityPass#99', { iterations: 20_000 });

    const flippedChar = envelope.ciphertextBase64[0] === 'A' ? 'B' : 'A';
    const tampered = {
      ...envelope,
      ciphertextBase64: `${flippedChar}${envelope.ciphertextBase64.slice(1)}`,
    };

    await expect(decryptVault(tampered, 'IntegrityPass#99')).rejects.toBeInstanceOf(
      VaultCryptoError,
    );
  });

  it('fails closed on empty passphrase', async () => {
    const vault = createDemoVault();
    await expect(encryptVault(vault, '')).rejects.toMatchObject({
      code: 'EMPTY_PASSPHRASE',
    });
  });

  it('supports encrypted .kpxc.json and KeePass CSV portability roundtrips', async () => {
    const vault = createDemoVault(new Date('2026-06-01T00:00:00.000Z'));

    // Encrypted .kpxc.json export + import
    const exportedJson = await exportVaultToEncryptedKpxcJson(vault, 'BackupPass!42');
    const imported = await importEncryptedKpxcJson(exportedJson, 'BackupPass!42');
    expect(imported.vault.entries).toHaveLength(12);

    // KeePass CSV export + import into a clean vault
    const csv = exportVaultToKeePassCsv(vault);
    expect(csv).toContain('Group,Title,Username,Password,URL,Notes,TOTP');
    const emptyVault = { ...vault, entries: [] };
    const csvImported = importVaultFromKeePassCsv(csv, emptyVault);
    expect(csvImported.importedCount).toBe(12);
    expect(csvImported.vault.entries[0]!.title).toBe(vault.entries[0]!.title);
    expect(csvImported.vault.entries[0]!.totpSecret).toBe(vault.entries[0]!.totpSecret);
  });
});
