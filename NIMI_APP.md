# KeePassXC (Demo & Security Audit Preview — Real Password Custody Paused)

> **Important Notice**: Real personal or production password storage in this browser preview is **paused**. This build does not open or write native desktop KeePassXC `.kdbx` databases and should be used only with non-sensitive demonstration data for password generation, TOTP preview, and offline hygiene auditing.

## What you can safely do today

1. **Explore the ephemeral in-memory sample vault** — Opens with 12 non-sensitive demonstration credentials. Unencrypted sessions stay **strictly in memory** and are **never** written to browser `localStorage` (any legacy unencrypted key from earlier builds is automatically deleted on startup).
2. **Generate high-entropy credentials & preview TOTP codes** — Use the **Generator** tab for CSPRNG passwords/Diceware passphrases with Shannon entropy estimates, or test RFC 6238 TOTP code generation on sample entries.
3. **Audit password hygiene offline** — Open **Security Audit** for a deterministic `0–100` health score across weak, reused, stale, and missing-2FA sample entries.
4. **Encrypt before persisting** — Clicking **Lock / Passphrase** encrypts the database locally with Web Crypto `PBKDF2-SHA256` (210,000 iterations) + `AES-256-GCM` and stores **only** the authenticated ciphertext envelope.

## On-Device Security Advisor (Nimi Runtime)

Click **Security Coach** whenever you want a rotation checklist powered strictly by a local on-device model (`security_advisor` slot declares `local_only: true` and `allowed_routes: [local]`). Raw passwords, TOTP secrets, usernames, URLs, and notes are stripped before prompting; only aggregate hygiene metadata is sent.

## Cross-App Audit Integration

When connected to Nimi Runtime, `io.github.nimiplatform.keepassxc.audit.v1` passively exposes read-only `audit.get_health_summary` returning aggregate hygiene counts only (zero secret fields).

## Data, Storage & Limitations

- **Zero plaintext persistence**: Unencrypted vault contents are never written to `localStorage` or `sessionStorage`. Only AES-256-GCM ciphertext envelopes are persisted when you explicitly lock with a master passphrase.
- **Native KeePassXC custody paused**: Native `.kdbx` binary interoperability, hardware YubiKey challenge-response, OS SSH-Agent integration, and desktop KeePassXC native messaging are not present in this browser build. Do not store real secrets here.
- Zero external network requests or telemetry.

## Help & Upstream Project

- Issue tracker: https://github.com/nimiplatform/keepassxc/issues
- Upstream KeePassXC project (GPL-3.0 License): https://github.com/keepassxreboot/keepassxc
