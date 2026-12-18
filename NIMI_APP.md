# KeePassXC — Local-Only Sovereign Password Vault

KeePassXC is a strictly local-only, privacy-sovereign password vault inspired by the KeePassXC desktop security manager. Organize credentials across hierarchical groups, lock your database with real Web Crypto **AES-256-GCM + PBKDF2-SHA256** authenticated encryption, generate cryptographically secure passwords and Diceware passphrases, compute live **RFC 6238 TOTP** two-factor codes, run zero-network security health audits, and invoke an optional **strictly on-device (`local_only: true`) Security Advisor** without ever exposing raw secrets.

## First Steps

1. **Explore the pre-unlocked Personal Sovereign Vault immediately** — KeePassXC opens straight into a local sample vault containing 12 non-sensitive demonstration credentials across `General`, `Email`, `Banking`, `Development`, `SSH & API Keys`, and `Passkeys`. No account, server, or Nimi sign-in is required to inspect entries, copy live TOTP codes, edit credentials, generate passwords, or run health audits.
2. **Lock with a Master Passphrase or export `.kpxc.json`** — Click **Lock / Passphrase** in the toolbar to protect your vault with a master passphrase derived via `PBKDF2-SHA256` (210,000 iterations) and encrypted with `AES-256-GCM` (random 16-byte salt and 12-byte IV). Locking immediately removes plaintext vault contents from browser storage until you unlock with the correct passphrase.
3. **Generate high-entropy credentials & live TOTP codes** — Switch to the **Generator** tab to create CSPRNG passwords or Diceware passphrases with exact Shannon entropy bits and offline crack-time estimates, or open any entry with a Base32 TOTP secret to copy live 6-digit 2FA codes with a 30-second countdown ring.
4. **Audit password hygiene offline** — Open **Security Audit** to inspect your deterministic `0–100` Security Health Score covering reused passwords, weak entropy (< 55 bits), missing 2FA/TOTP, and stale credentials (> 365 days), then jump directly to flagged entries to rotate them.

## Strictly Local-Only On-Device Security Advisor (Nimi Runtime)

Click **Security Coach** in the toolbar whenever you want an AI-assisted **Vault Rotation & 2FA Hardening Action Plan** powered by your connected Nimi PC's local inference runtime:

- **Hard `local_only: true` Routing Constraint** — The `security_advisor` AI slot declares `local_only: true` and `allowed_routes: [local]`. Nimi Runtime enforces that inference executes strictly on a local on-device model and never routes to cloud or external API providers.
- **Strict Raw-Secret Redaction** — Raw passwords, TOTP secrets, private keys, usernames, URLs, and notes are **never** included in AI prompts. Only sanitized aggregate metadata (entry titles, group names, password age in days, entropy bit score, reuse count, and whether TOTP is enabled) is sent to your local model, backed by a fail-closed runtime redaction guard.
- **One-Click Rotation Checklist** — Save the generated plan back into your vault as a dated Security Rotation Checklist note entry.

If Nimi is disconnected or no local model is configured for `security_advisor`, invoking the advisor opens Nimi Center to guide local model selection while keeping your local vault state intact.

## Privacy-Safe Cross-App Audit Integration

When connected to Nimi Runtime, KeePassXC passively provides the read-only local integration `io.github.nimiplatform.keepassxc.audit.v1` with operation `audit.get_health_summary`. It returns only aggregate vault hygiene counts and health scores (`healthScore`, total/weak/reused/missing-2FA/stale counts, and per-group entry counts) and never exposes credentials, titles, usernames, passwords, TOTP secrets, or notes.

## Data, Cryptography & Privacy

- All vault records and encrypted envelopes stay strictly on your device in local browser storage (`localStorage`), or in portable `.kpxc.json`, KeePass CSV, and JSON files that you explicitly export.
- Vault encryption uses the browser's native Web Crypto API (`crypto.subtle`): `PBKDF2` with `SHA-256` (210,000 iterations), random 128-bit salt, random 96-bit IV, and `AES-256-GCM` authenticated encryption.
- KeePassXC makes zero direct external network requests and collects zero telemetry.
- When you lock the vault with a master passphrase, plaintext storage is cleared and only the authenticated ciphertext envelope remains persisted locally.

## Limitations

- This standalone local-only edition operates in the browser using Web Crypto `.kpxc.json` encrypted envelopes, KeePass CSV, and JSON rather than native desktop `.kdbx` binary files, hardware YubiKey challenge-response, OS SSH-Agent sockets, or native browser auto-type extensions.
- Because passwords cannot be recovered if you forget your master passphrase, export an encrypted `.kpxc.json` backup regularly and keep your passphrase stored safely offline.

## Help & Upstream Project

- KeePassXC Nimi adaptation & issue tracker: https://github.com/nimiplatform/keepassxc/issues
- Upstream KeePassXC project (GPL-3.0 License): https://github.com/keepassxreboot/keepassxc
- KeePassXC documentation: https://keepassxc.org/docs/
