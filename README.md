> **Independent Nimi adaptation** of [keepassxreboot/keepassxc](https://github.com/keepassxreboot/keepassxc)
>
> Nimi maintains this unofficial fork. No upstream endorsement is implied. [Report issues with this version to Nimi](https://github.com/nimiplatform/nimi/issues).
>
> Upstream maintainers are welcome to take over the integration. We honor requests to remove it even when the license allows continued use. [Adaptation policy](https://github.com/nimiplatform/nimi/blob/main/OPEN_SOURCE_ADAPTATIONS.md) · [ecosystem@nimi.ai](mailto:ecosystem@nimi.ai)

# KeePassXC (Nimi Local-Only Adaptation)

Privacy-sovereign, strictly local-only Nimi v2 adaptation of [KeePassXC](https://github.com/keepassxreboot/keepassxc) (`managed-web` + `web` carriers, dev port `4502`).

## Upstream Provenance & License

- **Upstream repository**: `https://github.com/keepassxreboot/keepassxc`
- **Upstream baseline commit**: `ba97817` (`Document apt installation option for browser extension (#14107)`)
- **License**: GPL-3.0 (see `COPYING` and `LICENSE.GPL-3`)

## Architecture

- **Real Web Crypto Vault Encryption (`src/core/crypto.ts`)**: `PBKDF2-SHA256` (210,000 iterations) + random 16-byte salt + random 12-byte IV + `AES-256-GCM` authenticated encryption for `.kpxc.json` vault envelopes and local lock/unlock.
- **Security Engine (`src/core/security.ts`)**: CSPRNG password & Diceware passphrase generator, Shannon/pool entropy calculator, RFC 6238 HMAC-SHA1 TOTP generator, zero-network health auditor, and fail-closed raw-secret redaction sanitizer.
- **Portability (`src/core/portability.ts`)**: Encrypted `.kpxc.json`, KeePassXC RFC 4180 CSV, and plain JSON export/import.
- **Nimi v2 Local-Only Integration (`src/nimi/`)**:
  - `security_advisor` AI slot pinned with `local_only: true` and `allowed_routes: [local]`.
  - Read-only aggregate integration provider `io.github.nimiplatform.keepassxc.audit.v1` (`audit.get_health_summary`).
  - Non-intrusive `<nimi-shell app-id="io.github.nimiplatform.keepassxc"></nimi-shell>` mounted as an empty sibling of `#root` with passive lifecycle retention across transient disconnects.

## Development & Verification

```bash
pnpm install
pnpm exec nimi-app sync
pnpm exec tsc --noEmit
pnpm test
pnpm run build
pnpm run build:web
pnpm exec nimi-app check --json
pnpm exec nimi-app pack --target desktop-universal --json
```
