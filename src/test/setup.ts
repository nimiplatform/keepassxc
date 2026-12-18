import { webcrypto } from 'node:crypto';
import '@testing-library/jest-dom/vitest';

// Ensure Node's standards-compliant Web Crypto API (PBKDF2, AES-GCM, HMAC-SHA1)
// is available cleanly under jsdom tests.
if (!globalThis.crypto || !globalThis.crypto.subtle) {
  Object.defineProperty(globalThis, 'crypto', {
    value: webcrypto,
    configurable: true,
    writable: true,
  });
}
