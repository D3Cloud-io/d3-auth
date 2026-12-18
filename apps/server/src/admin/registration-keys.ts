import { randomBytes } from 'node:crypto';
import { AUDIT_EVENTS } from '../audit/events.js';
import type { AuditWriter } from '../audit/writer.js';
import type { Db } from '../db.js';
import type { SecretHasher } from '../security/hash.js';
import type { Manifest, ManifestProblem } from './manifest.js';

// Registration keys (AUTH-ADR-011). An owner-issued credential that registers apps from a manifest,
// so a new app needs no trip to the console.
//
// This is not dynamic client registration (REQ-014). Nobody can register anything without a key,
// a key is made only by the owner with fresh proof, and what it can do is narrow on purpose:
//
// - register a confidential web app from a manifest, parsed exactly as a pasted one is;
// - update or rotate the secret of an app a key registered, never one registered in the console;
// - only with addresses on the key's own host list;
// - never remove a role somebody holds, and never touch people, groups, grants or settings.
//
// A key stops working when it is revoked, when it expires, and when the owner who made it is no
// longer an active owner. Every use is audited and the alert recipients hear about it.

export const TOKEN_PREFIX = 'd3ak_';

/** `d3ak_<lookup>_<secret>`: the lookup finds the row before any hashing; only the secret is a secret. */
const TOKEN = /^d3ak_([a-z0-9]{16})_([A-Za-z0-9_-]{43})$/;

export const MAX_KEY_DAYS = 365;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface RegistrationKeySummary {
  id: string;
  name: string;
  /** The public half of the token, so the owner can tell which key a log line means. */
  lookup: string;
  allowedHosts: string[];
  createdAt: Date;
  expiresAt: Date | null;
  lastUsedAt: Date | null;
  revokedAt: Date | null;
  createdBy: string | null;
  /** Apps this key registered. */
  apps: number;
}

/** What a verified key carries into a request. */
export interface ActiveKey {
  id: string;
  name: string;
  lookup: string;
  allowedHosts: string[];
  /** The owner who made it: the actor on every audit row, and who is granted what it registers. */
  ownerId: string;
  expiresAt: Date | null;
}

export class RegistrationKeyError extends Error {
  constructor(
    readonly code: 'invalid_input' | 'not_found',
    message: string,
    readonly problems: ManifestProblem[] = [],
  ) {
    super(message);
    this.name = 'RegistrationKeyError';
  }
}

export const parseToken = (token: string): { lookup: string; secret: string } | undefined => {
  const match = TOKEN.exec(token);
  return match?.[1] && match[2] ? { lookup: match[1], secret: match[2] } : undefined;
};

// ─── Host lists ──────────────────────────────────────────────────────────────

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const isHostname = (value: string): boolean => value.length <= 253 && value.split('.').every((label) => LABEL.test(label));

/**
 * One entry of a key's host list: an exact host, or `*.` and a domain of at least two labels.
 * `*.com` would let a key register any address on the internet, so it is refused.
 */
export function readHostPattern(raw: string): { ok: true; value: string } | { ok: false; message: string } {
  const value = raw.trim().toLowerCase().replace(/\.$/, '');
  if (value === '') return { ok: false, message: 'An empty host. Remove it or enter one, like notes.example.com.' };
  if (value.includes('://') || value.includes('/') || value.includes(':')) {
    return { ok: false, message: `${raw.trim()}: just the host, like notes.example.com — no https:// or path or port.` };
  }
  if (value.startsWith('*.')) {
    const domain = value.slice(2);
    if (!isHostname(domain) || domain.split('.').length < 2) {
      return { ok: false, message: `${raw.trim()}: a wildcard needs a domain of at least two parts after it, like *.example.com.` };
    }
    return { ok: true, value };
  }
  if (value.includes('*')) return { ok: false, message: `${raw.trim()}: a wildcard can only be the first part, like *.example.com.` };
  if (!isHostname(value) || (value !== 'localhost' && value.split('.').length < 2)) {
    return { ok: false, message: `${raw.trim()}: that is not a host name.` };
  }
  return { ok: true, value };
}

export function hostAllowed(host: string, patterns: readonly string[]): boolean {
  const name = host.toLowerCase();
  return patterns.some((pattern) => (pattern.startsWith('*.') ? name.endsWith(pattern.slice(1)) && name.length > pattern.length - 1 : name === pattern));
}

/** Every address a manifest names, with the field it came from. */
const manifestAddresses = (manifest: Pick<Manifest, 'redirect_uris' | 'post_logout_redirect_uris' | 'backchannel_logout_uri' | 'home_url'>) => [
  ...manifest.redirect_uris.map((uri) => ({ field: 'redirect_uris', uri })),
  ...manifest.post_logout_redirect_uris.map((uri) => ({ field: 'post_logout_redirect_uris', uri })),
  ...(manifest.backchannel_logout_uri ? [{ field: 'backchannel_logout_uri', uri: manifest.backchannel_logout_uri }] : []),
  ...(manifest.home_url ? [{ field: 'home_url', uri: manifest.home_url }] : []),
];

/** Problems with a manifest this key may not register: a native app, or an address off its list. */
export function checkManifestForKey(manifest: Manifest, patterns: readonly string[]): ManifestProblem[] {
  const problems: ManifestProblem[] = [];
  if (manifest.client_type !== 'confidential_web') {
    problems.push({ field: 'client_type', message: 'A registration key registers web apps only. Register a native app in the console.' });
  }
  for (const { field, uri } of manifestAddresses(manifest)) {
    let host: string;
    try {
      host = new URL(uri).hostname;
    } catch {
      continue; // The manifest parser has already said so.
    }
    if (!hostAllowed(host, patterns)) {
      problems.push({ field, message: `${uri} is on ${host}, which this key may not register. Its hosts: ${patterns.join(', ')}.` });
    }
  }
  return problems;
}

/** Whether every address an app already has is on this key's list, so the key may change it. */
export function appWithinHosts(
  app: { redirectUris: string[]; postLogoutRedirectUris: string[]; backchannelLogoutUri: string | null; homeUrl: string | null },
  patterns: readonly string[],
): boolean {
  return manifestAddresses({
    redirect_uris: app.redirectUris,
    post_logout_redirect_uris: app.postLogoutRedirectUris,
    backchannel_logout_uri: app.backchannelLogoutUri ?? undefined,
    home_url: app.homeUrl ?? undefined,
  }).every(({ uri }) => {
    try {
      return hostAllowed(new URL(uri).hostname, patterns);
    } catch {
      return false;
    }
  });
}

// ─── The service ─────────────────────────────────────────────────────────────

export interface RegistrationKeys {
  list(): Promise<RegistrationKeySummary[]>;
  create(input: {
    name: unknown;
    allowedHosts: unknown;
    expiresInDays?: unknown;
    actorUserId: string;
    ip?: string | undefined;
  }): Promise<{ key: RegistrationKeySummary; token: string }>;
  revoke(input: { id: string; actorUserId: string; ip?: string | undefined }): Promise<void>;
  /** The key a token names, if it is live; otherwise why not, for the audit row. Never throws on bad input. */
  verify(token: string): Promise<{ ok: true; key: ActiveKey } | { ok: false; lookup: string | undefined; reason: string }>;
}

const SUMMARY = {
  createdBy: { select: { email: true } },
  _count: { select: { apps: true } },
} as const;

type KeyRow = {
  id: string;
  name: string;
  lookup: string;
  allowedHosts: string[];
  createdAt: Date;
  expiresAt: Date | null;
  lastUsedAt: Date | null;
  revokedAt: Date | null;
  createdBy: { email: string } | null;
  _count: { apps: number };
};

const summarise = (row: KeyRow): RegistrationKeySummary => ({
  id: row.id,
  name: row.name,
  lookup: row.lookup,
  allowedHosts: row.allowedHosts,
  createdAt: row.createdAt,
  expiresAt: row.expiresAt,
  lastUsedAt: row.lastUsedAt,
  revokedAt: row.revokedAt,
  createdBy: row.createdBy?.email ?? null,
  apps: row._count.apps,
});

const DAY = 24 * 60 * 60 * 1000;
/** Writing last-used on every request would be a write per call for nothing; once a minute says enough. */
const TOUCH_EVERY = 60 * 1000;

export function createRegistrationKeys(deps: { db: Db; hasher: SecretHasher; audit: AuditWriter }): RegistrationKeys {
  const { db, hasher, audit } = deps;
  /** An Argon2id of nothing anybody holds, so an unknown lookup costs what a known one does. */
  const decoy = hasher.hash(randomBytes(32).toString('base64url'));

  return {
    async list() {
      const rows = await db.registrationKey.findMany({ orderBy: { createdAt: 'desc' }, include: SUMMARY });
      return rows.map((row) => summarise(row));
    },

    async create({ name, allowedHosts, expiresInDays, actorUserId, ip }) {
      const problems: ManifestProblem[] = [];
      const label = typeof name === 'string' ? name.trim() : '';
      if (label === '' || label.length > 80) problems.push({ field: 'name', message: 'Name the key, in up to 80 characters: who or what will hold it.' });

      const hosts: string[] = [];
      if (!Array.isArray(allowedHosts) || allowedHosts.length === 0) {
        problems.push({ field: 'allowedHosts', message: 'List at least one host this key may register apps on, like *.example.com.' });
      } else {
        for (const raw of allowedHosts) {
          const read = typeof raw === 'string' ? readHostPattern(raw) : ({ ok: false, message: 'Hosts must be text.' } as const);
          if (read.ok) {
            if (!hosts.includes(read.value)) hosts.push(read.value);
          } else problems.push({ field: 'allowedHosts', message: read.message });
        }
        if (hosts.length > 20) problems.push({ field: 'allowedHosts', message: 'Up to 20 hosts per key.' });
      }

      let expiresAt: Date | null = null;
      if (expiresInDays !== undefined && expiresInDays !== null && expiresInDays !== '') {
        const days = Number(expiresInDays);
        if (!Number.isInteger(days) || days < 1 || days > MAX_KEY_DAYS) {
          problems.push({ field: 'expiresInDays', message: `Expiry is 1 to ${String(MAX_KEY_DAYS)} days, or none.` });
        } else expiresAt = new Date(Date.now() + days * DAY);
      }
      if (problems.length > 0) throw new RegistrationKeyError('invalid_input', 'That key cannot be made as it is.', problems);

      const lookup = randomBytes(8).toString('hex');
      const secret = randomBytes(32).toString('base64url');
      const row = await db.registrationKey.create({
        data: { name: label, lookup, secretHash: await hasher.hash(secret), allowedHosts: hosts, createdById: actorUserId, expiresAt },
        include: SUMMARY,
      });
      await audit.write({
        event: AUDIT_EVENTS.registrationKeyCreated,
        actorUserId,
        targetType: 'registration_key',
        targetId: row.id,
        ip,
        detail: { name: label, lookup, allowedHosts: hosts, expiresAt: expiresAt?.toISOString() ?? null },
      });
      // Shown once, in this answer. Nothing can print it again.
      return { key: summarise(row), token: `${TOKEN_PREFIX}${lookup}_${secret}` };
    },

    async revoke({ id, actorUserId, ip }) {
      const row = UUID.test(id) ? await db.registrationKey.findUnique({ where: { id } }) : null;
      if (!row) throw new RegistrationKeyError('not_found', 'There is no registration key with that id.');
      if (row.revokedAt) return;
      await db.registrationKey.update({ where: { id }, data: { revokedAt: new Date() } });
      await audit.write({
        event: AUDIT_EVENTS.registrationKeyRevoked,
        actorUserId,
        targetType: 'registration_key',
        targetId: id,
        ip,
        detail: { name: row.name, lookup: row.lookup },
      });
    },

    async verify(token) {
      const parsed = parseToken(token);
      if (!parsed) {
        // Same cost as a real check, so a malformed token says nothing by how fast it fails.
        await hasher.verify(await decoy, token);
        return { ok: false, lookup: undefined, reason: 'malformed' };
      }
      const row = await db.registrationKey.findUnique({
        where: { lookup: parsed.lookup },
        include: { createdBy: { select: { id: true, kind: true, status: true } } },
      });
      const matches = await hasher.verify(row?.secretHash ?? (await decoy), parsed.secret);
      if (!row || !matches) return { ok: false, lookup: parsed.lookup, reason: 'unknown' };

      const now = new Date();
      if (row.revokedAt) return { ok: false, lookup: row.lookup, reason: 'revoked' };
      if (row.expiresAt && row.expiresAt <= now) return { ok: false, lookup: row.lookup, reason: 'expired' };
      // A key speaks for the owner who made it, so it is only as good as that owner's standing.
      if (row.createdBy?.kind !== 'owner' || row.createdBy.status !== 'active') {
        return { ok: false, lookup: row.lookup, reason: 'owner_gone' };
      }

      if (!row.lastUsedAt || now.getTime() - row.lastUsedAt.getTime() > TOUCH_EVERY) {
        await db.registrationKey.update({ where: { id: row.id }, data: { lastUsedAt: now } });
      }
      return {
        ok: true,
        key: { id: row.id, name: row.name, lookup: row.lookup, allowedHosts: row.allowedHosts, ownerId: row.createdBy.id, expiresAt: row.expiresAt },
      };
    },
  };
}
