import { decryptVault, encryptVault, isEncryptedVaultEnvelope, isValidVaultDatabase } from './crypto';
import { DEFAULT_VAULT_GROUPS } from './seed';
import type { EncryptedVaultEnvelope, VaultDatabase, VaultEntry, VaultGroup } from './types';

function escapeCsvCell(value: string): string {
  if (/[",\r\n]/u.test(value)) {
    return `"${value.replace(/"/gu, '""')}"`;
  }
  return value;
}

/**
 * Serializes a VaultDatabase to KeePassXC-compatible RFC 4180 CSV.
 */
export function exportVaultToKeePassCsv(vault: VaultDatabase): string {
  const groupNameMap = new Map(vault.groups.map((g) => [g.id, g.name]));
  const headers = [
    'Group',
    'Title',
    'Username',
    'Password',
    'URL',
    'Notes',
    'TOTP',
    'Last Modified',
    'Created',
  ];

  const lines = [headers.join(',')];
  for (const entry of vault.entries) {
    const groupName = groupNameMap.get(entry.groupId) ?? 'General';
    const row = [
      groupName,
      entry.title,
      entry.username,
      entry.password,
      entry.url,
      entry.notes,
      entry.totpSecret ?? '',
      entry.updatedAt,
      entry.createdAt,
    ].map(escapeCsvCell);
    lines.push(row.join(','));
  }

  return lines.join('\r\n');
}

function parseCsvRows(csvText: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < csvText.length; i += 1) {
    const ch = csvText[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (csvText[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (csvText[i + 1] === '\n') i += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((cell) => cell.trim().length > 0));
}

/**
 * Parses a KeePassXC CSV export and merges entries into an existing vault (or creates a new one).
 */
export function importVaultFromKeePassCsv(
  csvText: string,
  baseVault: VaultDatabase,
  now: Date = new Date(),
): { readonly vault: VaultDatabase; readonly importedCount: number } {
  const rows = parseCsvRows(csvText);
  if (rows.length < 2) {
    throw new Error('CSV file must include a header row and at least one entry row.');
  }

  const headerRow = rows[0]!.map((h) => h.trim().toLowerCase());
  const col = (names: readonly string[]): number => {
    for (const name of names) {
      const idx = headerRow.indexOf(name);
      if (idx >= 0) return idx;
    }
    return -1;
  };

  const groupIdx = col(['group', 'folder', 'category']);
  const titleIdx = col(['title', 'name', 'account']);
  const userIdx = col(['username', 'user', 'login']);
  const passIdx = col(['password', 'pass', 'secret']);
  const urlIdx = col(['url', 'website', 'uri']);
  const notesIdx = col(['notes', 'comment', 'comments']);
  const totpIdx = col(['totp', 'otp', '2fa']);
  const modIdx = col(['last modified', 'updated', 'modified']);
  const createdIdx = col(['created', 'created at']);

  if (titleIdx === -1) {
    throw new Error('CSV header must contain a "Title" (or "Name") column.');
  }

  const groups: VaultGroup[] = [...baseVault.groups];
  const groupByName = new Map(groups.map((g) => [g.name.toLowerCase(), g.id]));
  const newEntries: VaultEntry[] = [];
  const nowIso = now.toISOString();

  for (let r = 1; r < rows.length; r += 1) {
    const cells = rows[r]!;
    const title = (cells[titleIdx] ?? '').trim();
    if (!title) continue;

    const rawGroup = groupIdx >= 0 ? (cells[groupIdx] ?? '').trim() : 'General';
    const cleanGroupName = rawGroup.split('/').pop()?.trim() || 'General';
    let groupId = groupByName.get(cleanGroupName.toLowerCase());
    if (!groupId) {
      groupId = `grp-${cleanGroupName.toLowerCase().replace(/[^a-z0-9]+/gu, '-')}-${r}`;
      const newGroup: VaultGroup = {
        id: groupId,
        name: cleanGroupName,
        icon: 'folder',
        description: `Imported from KeePass CSV (${cleanGroupName})`,
      };
      groups.push(newGroup);
      groupByName.set(cleanGroupName.toLowerCase(), groupId);
    }

    const rawTotp = totpIdx >= 0 ? (cells[totpIdx] ?? '').trim() : '';
    const extractedTotp = extractTotpSecretFromUriOrRaw(rawTotp);
    const createdAt =
      createdIdx >= 0 && cells[createdIdx]?.trim() ? cells[createdIdx]!.trim() : nowIso;
    const updatedAt =
      modIdx >= 0 && cells[modIdx]?.trim() ? cells[modIdx]!.trim() : nowIso;

    newEntries.push({
      id: `imp-${now.getTime()}-${r}-${Math.random().toString(36).slice(2, 6)}`,
      groupId,
      title,
      username: userIdx >= 0 ? (cells[userIdx] ?? '').trim() : '',
      password: passIdx >= 0 ? (cells[passIdx] ?? '') : '',
      url: urlIdx >= 0 ? (cells[urlIdx] ?? '').trim() : '',
      notes: notesIdx >= 0 ? (cells[notesIdx] ?? '').trim() : '',
      ...(extractedTotp ? { totpSecret: extractedTotp } : {}),
      tags: ['imported-csv'],
      favorite: false,
      entryType: 'login',
      createdAt,
      updatedAt,
      passwordChangedAt: updatedAt,
    });
  }

  if (newEntries.length === 0) {
    throw new Error('No valid entries found in the provided CSV file.');
  }

  return {
    importedCount: newEntries.length,
    vault: {
      ...baseVault,
      updatedAt: nowIso,
      groups,
      entries: [...baseVault.entries, ...newEntries],
    },
  };
}

export function extractTotpSecretFromUriOrRaw(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    try {
      const parsed = new URL(trimmed);
      const secret = parsed.searchParams.get('secret')?.trim();
      return secret || undefined;
    } catch {
      return undefined;
    }
  }
  return trimmed;
}

export function exportVaultToPlainJson(vault: VaultDatabase): string {
  return JSON.stringify(vault, null, 2);
}

export function parsePlainJsonVault(jsonText: string): VaultDatabase {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new Error('Invalid JSON file.');
  }
  if (!isValidVaultDatabase(parsed)) {
    throw new Error('JSON file does not match KeePassXC VaultDatabase v1 schema.');
  }
  return {
    ...parsed,
    groups: parsed.groups.length > 0 ? parsed.groups : [...DEFAULT_VAULT_GROUPS],
  };
}

export async function exportVaultToEncryptedKpxcJson(
  vault: VaultDatabase,
  passphrase: string,
): Promise<string> {
  const envelope = await encryptVault(vault, passphrase);
  return JSON.stringify(envelope, null, 2);
}

export function parseEncryptedKpxcJson(jsonText: string): EncryptedVaultEnvelope {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new Error('Invalid .kpxc.json file (malformed JSON).');
  }
  if (!isEncryptedVaultEnvelope(parsed)) {
    throw new Error('File is not a valid KeePassXC encrypted envelope (.kpxc.json).');
  }
  return parsed;
}

export async function importEncryptedKpxcJson(
  jsonText: string,
  passphrase: string,
): Promise<{ readonly vault: VaultDatabase; readonly envelope: EncryptedVaultEnvelope }> {
  const envelope = parseEncryptedKpxcJson(jsonText);
  const vault = await decryptVault(envelope, passphrase);
  return { vault, envelope };
}
