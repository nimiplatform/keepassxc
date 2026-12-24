# KeePassXC (Demo & Security Audit Preview — Real Password Custody Paused)

> **Important Notice**: Real personal or production password storage in this browser preview is **paused**. This build does not open or write native desktop KeePassXC `.kdbx` databases and should be used only with non-sensitive demonstration data for password generation, TOTP preview, and offline hygiene auditing.

## What you can safely do today

1. **Explore the ephemeral in-memory sample vault** — Opens with 12 non-sensitive demonstration credentials when no saved vault is present. Unencrypted sessions stay **strictly in memory** and are **never** written to browser `localStorage`. If legacy unencrypted data (`keepassxc_nimi_vault_v1`) from an earlier preview build is detected, it is loaded non-destructively into memory so you can encrypt-migrate or export a backup before explicitly removing the legacy copy.
2. **Generate high-entropy credentials & preview TOTP codes** — Use the **Generator** tab for CSPRNG passwords/Diceware passphrases with Shannon entropy estimates, or test RFC 6238 TOTP code generation on sample entries.
3. **Audit password hygiene offline** — Open **Security Audit** for a deterministic `0–100` health score across weak, reused, stale, and missing-2FA sample entries.
4. **Encrypt before persisting** — Clicking **Lock / Passphrase** encrypts the database locally with Web Crypto `PBKDF2-SHA256` (210,000 iterations) + `AES-256-GCM` and stores **only** the authenticated ciphertext envelope.

## On-Device Security Advisor (Nimi Runtime)

Click **Security Coach** whenever you want a rotation checklist powered strictly by a local on-device model (`security_advisor` slot declares `local_only: true` and `allowed_routes: [local]`). Raw passwords, TOTP secrets, usernames, URLs, and notes are stripped before prompting; only aggregate hygiene metadata is sent.

## Cross-App Audit Integration

When connected to Nimi Runtime, `io.github.nimiplatform.keepassxc.audit.v1` passively exposes read-only `audit.get_health_summary` returning aggregate hygiene counts only (zero secret fields).

## Data, Storage & Limitations

- **Zero plaintext persistence & safe legacy migration**: Unencrypted vault contents are never written to `localStorage` or `sessionStorage`. Only verified AES-256-GCM ciphertext envelopes are persisted when you explicitly lock with a master passphrase (failing closed in memory if browser storage is full or unavailable), and any legacy unencrypted key is removed only after verified encrypted migration or your explicit confirmation.
- **Native KeePassXC custody paused**: Native `.kdbx` binary interoperability, hardware YubiKey challenge-response, OS SSH-Agent integration, and desktop KeePassXC native messaging are not present in this browser build. Do not store real secrets here.
- Zero external network requests or telemetry.

## Help & Upstream Project

- Issue tracker: [Nimi Issues](https://github.com/nimiplatform/nimi/issues)
- Upstream KeePassXC project (GPL-3.0 License): https://github.com/keepassxreboot/keepassxc
