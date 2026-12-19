import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { NimiLocalAppTextTurnInput } from '@nimiplatform/sdk/app';
import { App } from './App';
import * as cryptoModule from './core/crypto';
import { decryptVault, encryptVault, isEncryptedVaultEnvelope } from './core/crypto';
import { createDemoVault } from './core/seed';
import {
  clearLockedEnvelope,
  LEGACY_PLAINTEXT_VAULT_STORAGE_KEY,
  LOCKED_ENVELOPE_STORAGE_KEY,
  loadPersistedVaultState,
  saveLockedEnvelope,
  VaultStorageError,
} from './core/storage';
import type { VaultDatabase } from './core/types';
import type { NimiShellElement, RequireRuntimeFn } from './nimi/runtime';

function createMockShell(): NimiShellElement {
  const target = new EventTarget();
  return Object.assign(target, {
    scope: null,
  }) as unknown as NimiShellElement;
}

describe('KeePassXC Nimi App UI, Local-Only Advisor & Transient Disconnect Retention', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it('renders pre-unlocked Personal Sovereign Vault with zero login wall and all stable hooks', () => {
    const vault = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const mockRequire = vi.fn() as unknown as RequireRuntimeFn;
    const mockShell = createMockShell();

    const { container } = render(
      <App initialVault={vault} requireRuntimeFn={mockRequire} shell={mockShell} />,
    );

    // Zero startup runtime prompts
    expect(mockRequire).not.toHaveBeenCalled();

    // Required top-level navigation and metric hooks
    expect(screen.getByTestId('kp-nav-vault')).toBeInTheDocument();
    expect(screen.getByTestId('kp-nav-generator')).toBeInTheDocument();
    expect(screen.getByTestId('kp-nav-audit')).toBeInTheDocument();
    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('12');
    expect(screen.getByTestId('kp-health-score').textContent).toMatch(/^\d+\/100$/u);
    expect(screen.getByTestId('kp-open-ai-btn')).toBeInTheDocument();

    // Zero intrusive permanent <nimi-model-pill> outside the on-demand drawer
    expect(screen.queryByTestId('kp-ai-drawer')).not.toBeInTheDocument();
    expect(container.querySelector('nimi-model-pill')).toBeNull();

    // Switch across Generator & Audit views cleanly
    fireEvent.click(screen.getByTestId('kp-nav-generator'));
    expect(screen.getByTestId('kp-generated-output')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('kp-nav-audit'));
    expect(screen.getByText(/Zero-Network Vault Security Health Audit/i)).toBeInTheDocument();
  });

  it('streams redacted local-only rotation plan and saves checklist note to vault (+1 entry)', async () => {
    const vault = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const mockShell = createMockShell();
    let capturedTurnInput: NimiLocalAppTextTurnInput | null = null;

    const mockRequire: RequireRuntimeFn = vi.fn(async () => ({
      ok: true as const,
      scope: {
        signal: new AbortController().signal,
        client: {
          ai: {
            text: {
              streamTurn: async (input: NimiLocalAppTextTurnInput) => {
                capturedTurnInput = input;
                async function* gen() {
                  yield {
                    type: 'delta',
                    text: '## Priority 1 — Rotate Weak & Reused\n- [ ] Rotate **Northstar Credit Union** to 24-char random password\n',
                  };
                  yield {
                    type: 'delta',
                    text: '- [ ] Split reused password on **npm Package Registry** and **Buildkite Staging CI**\n',
                  };
                  yield { type: 'completed' };
                }
                const iter = gen();
                return Object.assign(iter, {
                  cancel: async () => undefined,
                });
              },
            },
          },
        },
      },
    })) as unknown as RequireRuntimeFn;

    const { container } = render(
      <App initialVault={vault} requireRuntimeFn={mockRequire} shell={mockShell} />,
    );

    // Open on-demand Security Coach drawer
    fireEvent.click(screen.getByTestId('kp-open-ai-btn'));
    const drawer = screen.getByTestId('kp-ai-drawer');
    expect(drawer).toBeInTheDocument();
    expect(
      screen.getByText(/Local-Only On-Device Inference · Raw Passwords Redacted/i),
    ).toBeInTheDocument();

    // `<nimi-model-pill slot-id="security_advisor">` is mounted ONLY inside the drawer
    const pill = container.querySelector('nimi-model-pill');
    expect(pill).not.toBeNull();
    expect(pill?.getAttribute('slot-id')).toBe('security_advisor');

    // Run On-Device Security Audit
    fireEvent.click(screen.getByTestId('kp-ai-audit-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('kp-ai-output')).toHaveTextContent(
        /Northstar Credit Union/i,
      );
    });

    // Verify slotId, maxTokens, and strict secret redaction in sent messages
    expect(mockRequire).toHaveBeenCalledWith(
      expect.objectContaining({
        feature: 'On-Device Security Advisor',
        slotId: 'security_advisor',
      }),
    );
    expect(capturedTurnInput).not.toBeNull();
    expect(capturedTurnInput!.selection).toEqual({ slotId: 'security_advisor' });
    expect(capturedTurnInput!.maxTokens).toBe(1600);
    const sentPrompt = capturedTurnInput!.messages.map((m) => m.text).join('\n');
    for (const entry of vault.entries) {
      expect(sentPrompt).not.toContain(entry.password);
      if (entry.totpSecret) {
        expect(sentPrompt).not.toContain(entry.totpSecret);
      }
    }

    // 1-click Save Rotation Checklist Note to Vault increments kp-entry-count 12 -> 13
    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('12');
    fireEvent.click(screen.getByTestId('kp-ai-save-btn'));
    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('13');
    expect(screen.getByTestId('kp-inspector-title')).toHaveTextContent(
      /Security Rotation Checklist/i,
    );
  });

  it('surfaces local AI errors in kp-ai-error cleanly', async () => {
    const vault = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const mockShell = createMockShell();
    const mockRequire: RequireRuntimeFn = vi.fn(async () => ({
      ok: true as const,
      scope: {
        signal: new AbortController().signal,
        client: {
          ai: {
            text: {
              streamTurn: async () => {
                async function* gen() {
                  yield {
                    type: 'failed',
                    reasonCode: 'LOCAL_MODEL_NOT_LOADED',
                    actionHint: 'Load a local model in Nimi Center',
                  };
                }
                return Object.assign(gen(), { cancel: async () => undefined });
              },
            },
          },
        },
      },
    })) as unknown as RequireRuntimeFn;

    render(<App initialVault={vault} requireRuntimeFn={mockRequire} shell={mockShell} />);

    fireEvent.click(screen.getByTestId('kp-open-ai-btn'));
    fireEvent.click(screen.getByTestId('kp-ai-audit-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('kp-ai-error')).toHaveTextContent(
        /LOCAL_MODEL_NOT_LOADED/u,
      );
    });
  });

  it('retains all local vault state across nimi:scope-change({ scope: null, retained: true }) transient disconnect', () => {
    const vault = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const mockShell = createMockShell();

    render(<App initialVault={vault} shell={mockShell} />);

    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('12');
    expect(screen.getByTestId('kp-inspector-title')).toHaveTextContent(
      'Proton Mail (Personal)',
    );

    // Simulate transient Nimi Runtime disconnect
    act(() => {
      mockShell.dispatchEvent(
        new CustomEvent('nimi:scope-change', {
          detail: {
            scope: null,
            retained: true,
            reason: 'transient-disconnect',
          },
        }),
      );
    });

    // Local vault entries and selection remain completely intact
    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('12');
    expect(screen.getByTestId('kp-inspector-title')).toHaveTextContent(
      'Proton Mail (Personal)',
    );
  });

  it('rejects wrong master passphrase on LockScreen and unlocks with the correct passphrase', async () => {
    const vault = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const envelope = await encryptVault(vault, 'EmeraldMasterKey#99', {
      iterations: 20_000,
    });
    const mockShell = createMockShell();

    render(
      <App
        initialVault={undefined}
        initialLockedEnvelope={envelope}
        shell={mockShell}
      />,
    );

    expect(screen.getByTestId('kp-lock-screen')).toBeInTheDocument();

    fireEvent.change(screen.getByTestId('kp-unlock-input'), {
      target: { value: 'WrongPassphrase!' },
    });
    fireEvent.click(screen.getByTestId('kp-unlock-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('kp-unlock-error')).toHaveTextContent(
        /Incorrect master passphrase/i,
      );
    });

    fireEvent.change(screen.getByTestId('kp-unlock-input'), {
      target: { value: 'EmeraldMasterKey#99' },
    });
    fireEvent.click(screen.getByTestId('kp-unlock-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('12');
    });
  });

  it('never writes plaintext vault JSON to localStorage during fresh unencrypted sessions', () => {
    window.localStorage.clear();
    const demo = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const mockShell = createMockShell();

    render(<App initialVault={demo} shell={mockShell} />);

    // Visible pause/demo security notice is always rendered
    expect(screen.getByTestId('kp-security-notice')).toHaveTextContent(/do not store real passwords/i);

    // Mutate vault in memory (create a new entry) while unencrypted
    fireEvent.click(screen.getByTestId('kp-new-entry-btn'));
    fireEvent.change(screen.getByLabelText(/Title/i), {
      target: { value: 'Ephemeral In-Memory Entry' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Save Entry/i }));
    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('13');

    // Zero plaintext vault or raw passwords written to localStorage
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).toBeNull();
    expect(window.localStorage.getItem(LOCKED_ENVELOPE_STORAGE_KEY)).toBeNull();
    const allStorageText = Object.values(window.localStorage).join('\n');
    for (const entry of demo.entries) {
      expect(allStorageText).not.toContain(entry.password);
    }
  });

  it('loads existing keepassxc_nimi_vault_v1 legacy entries into memory on startup WITHOUT deleting keepassxc_nimi_vault_v1', () => {
    window.localStorage.clear();
    const base = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const legacyCustomVault: VaultDatabase = {
      ...base,
      name: 'Recovered Legacy User Vault',
      entries: [
        {
          ...base.entries[0]!,
          id: 'legacy-user-entry-1',
          title: 'My Irreplaceable Legacy SSH Key',
          username: 'legacy-owner',
          password: 'LegacySecretValue#7788',
        },
      ],
    };
    const serializedLegacy = JSON.stringify(legacyCustomVault);
    window.localStorage.setItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY, serializedLegacy);

    const bootstrapped = loadPersistedVaultState();
    expect(bootstrapped.hasLegacyPlaintextInStorage).toBe(true);
    expect(bootstrapped.loadedFromLegacyPlaintext).toBe(true);
    expect(bootstrapped.legacyVaultRecoverable?.name).toBe('Recovered Legacy User Vault');
    expect(bootstrapped.vault?.entries).toHaveLength(1);
    expect(bootstrapped.vault?.entries[0]?.title).toBe('My Irreplaceable Legacy SSH Key');
    // Crucial: startup inspection MUST NOT delete legacy plaintext storage
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).toBe(serializedLegacy);

    // Rendering <App /> from persisted storage loads the user's legacy entry and keeps localStorage intact
    const mockShell = createMockShell();
    render(<App shell={mockShell} kdfIterations={20_000} />);

    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('1');
    expect(screen.getByTestId('kp-inspector-title')).toHaveTextContent(
      'My Irreplaceable Legacy SSH Key',
    );
    expect(screen.getByTestId('kp-security-notice')).toHaveTextContent(
      /loaded into memory without deleting your saved copy/i,
    );
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).toBe(serializedLegacy);

    // clearLockedEnvelope() must also NEVER delete keepassxc_nimi_vault_v1
    clearLockedEnvelope();
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).toBe(serializedLegacy);
  });

  it('migrates legacy vault to keepassxc_nimi_locked_envelope_v1 and removes keepassxc_nimi_vault_v1 ONLY after encrypted write succeeds, or via explicit user confirmation', async () => {
    window.localStorage.clear();
    const base = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const legacyVault: VaultDatabase = {
      ...base,
      name: 'Legacy Migration Vault',
      entries: base.entries.slice(0, 3),
    };
    window.localStorage.setItem(
      LEGACY_PLAINTEXT_VAULT_STORAGE_KEY,
      JSON.stringify(legacyVault),
    );

    const mockShell = createMockShell();
    const { unmount } = render(<App shell={mockShell} kdfIterations={20_000} />);

    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('3');
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).not.toBeNull();

    // Path A: Encrypt & Lock migrates to keepassxc_nimi_locked_envelope_v1 and removes legacy key
    fireEvent.click(screen.getByTestId('kp-lock-btn'));
    fireEvent.change(screen.getByLabelText(/^Master Passphrase$/i), {
      target: { value: 'MigrateMasterPass#2026' },
    });
    fireEvent.change(screen.getByLabelText(/Confirm Master Passphrase/i), {
      target: { value: 'MigrateMasterPass#2026' },
    });
    fireEvent.click(screen.getByTestId('kp-confirm-lock-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('kp-lock-screen')).toBeInTheDocument();
    });

    const savedEnvelopeRaw = window.localStorage.getItem(LOCKED_ENVELOPE_STORAGE_KEY);
    expect(savedEnvelopeRaw).not.toBeNull();
    const parsedEnvelope = JSON.parse(savedEnvelopeRaw!) as unknown;
    expect(isEncryptedVaultEnvelope(parsedEnvelope)).toBe(true);
    // Locking NEVER auto-deletes legacy plaintext storage; user must explicitly confirm removal
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).not.toBeNull();

    // Verify the migrated ciphertext decrypts back to the exact 3 legacy user entries
    if (isEncryptedVaultEnvelope(parsedEnvelope)) {
      const decrypted = await decryptVault(parsedEnvelope, 'MigrateMasterPass#2026');
      expect(decrypted.name).toBe('Legacy Migration Vault');
      expect(decrypted.entries).toHaveLength(3);
    }

    unmount();

    // Path B: Both locked envelope and legacy plaintext exist; legacy copy stays until explicit 2-step confirmation
    window.localStorage.setItem(
      LEGACY_PLAINTEXT_VAULT_STORAGE_KEY,
      JSON.stringify(legacyVault),
    );
    render(<App shell={mockShell} kdfIterations={20_000} />);

    expect(screen.getByTestId('kp-lock-screen')).toBeInTheDocument();
    expect(screen.getByTestId('kp-legacy-storage-notice')).toBeInTheDocument();
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).not.toBeNull();

    // First click asks for confirmation without deleting
    fireEvent.click(screen.getByTestId('kp-remove-legacy-btn'));
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).not.toBeNull();

    // Second click on explicit confirmation deletes legacy plaintext copy
    fireEvent.click(screen.getByTestId('kp-confirm-remove-legacy-btn'));
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).toBeNull();
    expect(screen.queryByTestId('kp-legacy-storage-notice')).not.toBeInTheDocument();
  });

  it('fails closed when localStorage.setItem throws QuotaExceededError during Lock (modal & quick relock) without wiping vault or deleting legacy data', async () => {
    window.localStorage.clear();
    const base = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const legacyVault: VaultDatabase = {
      ...base,
      name: 'Quota Protected Legacy Vault',
      entries: base.entries.slice(0, 2),
    };
    const legacyRaw = JSON.stringify(legacyVault);
    window.localStorage.setItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY, legacyRaw);

    const mockShell = createMockShell();
    const { unmount } = render(<App shell={mockShell} kdfIterations={20_000} />);
    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('2');

    // Simulate QuotaExceededError on localStorage.setItem during LockPassphraseModal
    const setItemSpy = vi
      .spyOn(Storage.prototype, 'setItem')
      .mockImplementation(() => {
        throw new DOMException('Quota exceeded while writing envelope', 'QuotaExceededError');
      });

    fireEvent.click(screen.getByTestId('kp-lock-btn'));
    fireEvent.change(screen.getByLabelText(/^Master Passphrase$/i), {
      target: { value: 'StrongMasterPass#2026' },
    });
    fireEvent.change(screen.getByLabelText(/Confirm Master Passphrase/i), {
      target: { value: 'StrongMasterPass#2026' },
    });
    fireEvent.click(screen.getByTestId('kp-confirm-lock-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('kp-lock-modal-error')).toHaveTextContent(/QuotaExceededError/i);
    });

    // Vault remains unlocked in memory, modal stays open, legacy key is untouched, and NO lock success message appears
    expect(screen.queryByTestId('kp-lock-screen')).not.toBeInTheDocument();
    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('2');
    expect(screen.getByTestId('kp-persistence-error')).toHaveTextContent(
      /Vault remains unlocked in memory/i,
    );
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).toBe(legacyRaw);
    expect(window.localStorage.getItem(LOCKED_ENVELOPE_STORAGE_KEY)).toBeNull();
    expect(screen.queryByText(/Vault encrypted \(AES-256-GCM\) and locked\./i)).not.toBeInTheDocument();

    setItemSpy.mockRestore();
    unmount();

    // Also test QuotaExceededError during handleQuickRelock ("Lock Now" after unlocking an encrypted vault)
    const preEncrypted = await encryptVault(legacyVault, 'QuickRelockPass#2026', {
      iterations: 20_000,
    });
    window.localStorage.setItem(LOCKED_ENVELOPE_STORAGE_KEY, JSON.stringify(preEncrypted));
    window.localStorage.setItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY, legacyRaw);

    render(<App shell={mockShell} kdfIterations={20_000} />);
    fireEvent.change(screen.getByTestId('kp-unlock-input'), {
      target: { value: 'QuickRelockPass#2026' },
    });
    fireEvent.click(screen.getByTestId('kp-unlock-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('2');
    });

    const relockSpy = vi
      .spyOn(Storage.prototype, 'setItem')
      .mockImplementation(() => {
        throw new DOMException('Storage quota full', 'QuotaExceededError');
      });

    fireEvent.click(screen.getByTestId('kp-lock-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('kp-persistence-error')).toHaveTextContent(/QuotaExceededError/i);
    });

    expect(screen.queryByTestId('kp-lock-screen')).not.toBeInTheDocument();
    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('2');
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).toBe(legacyRaw);
    expect(screen.queryByText(/Vault encrypted \(AES-256-GCM\) and locked\./i)).not.toBeInTheDocument();

    relockSpy.mockRestore();
  });

  it('fails closed when localStorage.setItem throws QuotaExceededError during active-passphrase edits and NEVER shows saved success toast', async () => {
    window.localStorage.clear();
    const base = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const initialEntriesVault: VaultDatabase = {
      ...base,
      entries: base.entries.slice(0, 2),
    };
    const legacyRaw = JSON.stringify(initialEntriesVault);
    const envelope = await encryptVault(initialEntriesVault, 'ActiveEditPass#99', {
      iterations: 20_000,
    });
    window.localStorage.setItem(LOCKED_ENVELOPE_STORAGE_KEY, JSON.stringify(envelope));
    window.localStorage.setItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY, legacyRaw);

    const mockShell = createMockShell();
    render(<App shell={mockShell} kdfIterations={20_000} />);

    // Unlock vault so activePassphrase is set
    fireEvent.change(screen.getByTestId('kp-unlock-input'), {
      target: { value: 'ActiveEditPass#99' },
    });
    fireEvent.click(screen.getByTestId('kp-unlock-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('2');
    });

    // Block all subsequent localStorage writes with QuotaExceededError
    const setItemSpy = vi
      .spyOn(Storage.prototype, 'setItem')
      .mockImplementation(() => {
        throw new DOMException('Quota exceeded on edit', 'QuotaExceededError');
      });

    const seenToasts: string[] = [];
    const observeToast = () => {
      const el = screen.queryByTestId('kp-toast');
      if (el?.textContent) {
        seenToasts.push(el.textContent);
      }
    };

    // Mutate vault while activePassphrase is active: add a new entry
    fireEvent.click(screen.getByTestId('kp-new-entry-btn'));
    fireEvent.change(screen.getByLabelText(/Title/i), {
      target: { value: 'Unpersisted Cloud Token' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Save Entry/i }));
    observeToast();

    // Never shows optimistic "Added ... to vault." toast immediately or after failure
    expect(
      screen.queryByText(/Added "Unpersisted Cloud Token" to vault\./i),
    ).not.toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByTestId('kp-persistence-error')).toHaveTextContent(
        /Encrypted persistence failed:.*QuotaExceededError.*Changes remain in memory only\./i,
      );
    });
    observeToast();

    // In-memory edit is preserved (count 2 -> 3), legacy key is preserved, failure toast shown, zero success toast
    expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('3');
    expect(screen.getByTestId('kp-inspector-title')).toHaveTextContent('Unpersisted Cloud Token');
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).toBe(legacyRaw);
    expect(screen.getByTestId('kp-toast')).toHaveTextContent(
      /Encrypted persistence failed:.*Changes remain in memory only\./i,
    );
    expect(
      seenToasts.some((t) => /Added "Unpersisted Cloud Token" to vault\./i.test(t)),
    ).toBe(false);

    // Also verify EntryInspector edit fails closed without showing 'Updated "..."'
    fireEvent.click(screen.getByRole('button', { name: /^Edit$/i }));
    fireEvent.change(screen.getByLabelText(/^Title$/i), {
      target: { value: 'Renamed Memory-Only Token' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Save Changes/i }));

    expect(
      screen.queryByText(/Updated "Renamed Memory-Only Token"\./i),
    ).not.toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByTestId('kp-inspector-title')).toHaveTextContent(
        'Renamed Memory-Only Token',
      );
      expect(screen.getByTestId('kp-toast')).toHaveTextContent(
        /Encrypted persistence failed:.*Changes remain in memory only\./i,
      );
    });
    expect(
      screen.queryByText(/Updated "Renamed Memory-Only Token"\./i),
    ).not.toBeInTheDocument();

    // Once storage quota recovers, clicking Retry Encrypted Save persists and clears the error banner
    setItemSpy.mockRestore();
    fireEvent.click(screen.getByTestId('kp-retry-save-btn'));

    await waitFor(() => {
      expect(screen.queryByTestId('kp-persistence-error')).not.toBeInTheDocument();
    });
    const persistedAfterRetry = JSON.parse(
      window.localStorage.getItem(LOCKED_ENVELOPE_STORAGE_KEY)!,
    ) as unknown;
    expect(isEncryptedVaultEnvelope(persistedAfterRetry)).toBe(true);
    if (isEncryptedVaultEnvelope(persistedAfterRetry)) {
      const decrypted = await decryptVault(persistedAfterRetry, 'ActiveEditPass#99');
      expect(decrypted.entries).toHaveLength(3);
      expect(decrypted.entries[0]?.title).toBe('Renamed Memory-Only Token');
    }
  });

  it('verifies immediate localStorage readback in saveLockedEnvelope before clearing legacy plaintext', async () => {
    window.localStorage.clear();
    const demo = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const legacyRaw = JSON.stringify(demo);
    window.localStorage.setItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY, legacyRaw);

    const envelope = await encryptVault(demo, 'ReadbackVerifyPass#1', {
      iterations: 20_000,
    });

    // Simulate silent storage write drop where setItem does not throw, but getItem returns null for the envelope
    const origGetItem = Storage.prototype.getItem;
    const getItemSpy = vi
      .spyOn(Storage.prototype, 'getItem')
      .mockImplementation(function (this: Storage, key: string) {
        if (key === LOCKED_ENVELOPE_STORAGE_KEY) {
          return null;
        }
        return origGetItem.call(this, key);
      });

    expect(() =>
      saveLockedEnvelope(envelope, { clearLegacyPlaintext: true }),
    ).toThrow(VaultStorageError);

    getItemSpy.mockRestore();
    // Legacy plaintext key MUST still be preserved because readback verification failed!
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).toBe(legacyRaw);
  });

  it('enforces monotonic revision ordering so a slower earlier encrypted edit never overwrites a newer edit', async () => {
    window.localStorage.clear();
    const base = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    const initialVault: VaultDatabase = {
      ...base,
      entries: base.entries.slice(0, 1),
    };
    const realEncrypt = cryptoModule.encryptVault;
    const envelope = await realEncrypt(initialVault, 'MonotonicPass#2026', {
      iterations: 20_000,
    });
    window.localStorage.setItem(LOCKED_ENVELOPE_STORAGE_KEY, JSON.stringify(envelope));

    const mockShell = createMockShell();
    render(<App shell={mockShell} kdfIterations={20_000} />);

    fireEvent.change(screen.getByTestId('kp-unlock-input'), {
      target: { value: 'MonotonicPass#2026' },
    });
    fireEvent.click(screen.getByTestId('kp-unlock-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('kp-entry-count')).toHaveTextContent('1');
    });

    let releaseFirstEdit: (() => void) | null = null;
    let encryptCallIndex = 0;
    const encryptSpy = vi
      .spyOn(cryptoModule, 'encryptVault')
      .mockImplementation(async (v, pass, opts) => {
        encryptCallIndex += 1;
        const callNum = encryptCallIndex;
        const result = await realEncrypt(v, pass, opts);
        if (callNum === 1) {
          await new Promise<void>((resolve) => {
            releaseFirstEdit = resolve;
          });
        }
        return result;
      });

    // Edit #1 (slow): add "First Older Entry"
    fireEvent.click(screen.getByTestId('kp-new-entry-btn'));
    fireEvent.change(screen.getByLabelText(/Title/i), {
      target: { value: 'First Older Entry' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Save Entry/i }));

    // Edit #2 (fast): add "Second Newer Entry" before Edit #1 resolves
    fireEvent.click(screen.getByTestId('kp-new-entry-btn'));
    fireEvent.change(screen.getByLabelText(/Title/i), {
      target: { value: 'Second Newer Entry' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Save Entry/i }));

    await waitFor(() => {
      expect(screen.getByTestId('kp-toast')).toHaveTextContent(
        /Added "Second Newer Entry" to vault\./i,
      );
    });

    // Now release slower Edit #1; monotonic revision check must prevent it from overwriting Edit #2
    await act(async () => {
      releaseFirstEdit?.();
    });

    encryptSpy.mockRestore();

    const finalEnvelope = JSON.parse(
      window.localStorage.getItem(LOCKED_ENVELOPE_STORAGE_KEY)!,
    ) as unknown;
    expect(isEncryptedVaultEnvelope(finalEnvelope)).toBe(true);
    if (isEncryptedVaultEnvelope(finalEnvelope)) {
      const decrypted = await decryptVault(finalEnvelope, 'MonotonicPass#2026');
      expect(decrypted.entries).toHaveLength(3);
      expect(decrypted.entries.map((e) => e.title)).toContain('Second Newer Entry');
      expect(decrypted.entries.map((e) => e.title)).toContain('First Older Entry');
    }
  });
});
