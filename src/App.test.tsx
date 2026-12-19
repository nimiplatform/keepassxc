import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { NimiLocalAppTextTurnInput } from '@nimiplatform/sdk/app';
import { App } from './App';
import { encryptVault } from './core/crypto';
import { createDemoVault } from './core/seed';
import {
  LEGACY_PLAINTEXT_VAULT_STORAGE_KEY,
  LOCKED_ENVELOPE_STORAGE_KEY,
  loadPersistedVaultState,
} from './core/storage';
import type { NimiShellElement, RequireRuntimeFn } from './nimi/runtime';

function createMockShell(): NimiShellElement {
  const target = new EventTarget();
  return Object.assign(target, {
    scope: null,
  }) as unknown as NimiShellElement;
}

describe('KeePassXC Nimi App UI, Local-Only Advisor & Transient Disconnect Retention', () => {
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

  it('purges legacy plaintext localStorage on boot and never persists unencrypted secrets', async () => {
    window.localStorage.clear();
    const demo = createDemoVault(new Date('2026-06-01T12:00:00.000Z'));
    window.localStorage.setItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY, JSON.stringify(demo));

    const bootstrapped = loadPersistedVaultState();
    expect(bootstrapped.vault).not.toBeNull();
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).toBeNull();
    expect(window.localStorage.getItem(LOCKED_ENVELOPE_STORAGE_KEY)).toBeNull();

    const mockShell = createMockShell();
    render(<App initialVault={demo} shell={mockShell} />);

    // Visible pause/demo security notice is always rendered
    expect(screen.getByTestId('kp-security-notice')).toHaveTextContent(/do not store real passwords/i);

    // No raw passwords or plaintext vault written to localStorage while unencrypted
    expect(window.localStorage.getItem(LEGACY_PLAINTEXT_VAULT_STORAGE_KEY)).toBeNull();
    const allStorageText = Object.values(window.localStorage).join('\n');
    for (const entry of demo.entries) {
      expect(allStorageText).not.toContain(entry.password);
    }
  });
});
