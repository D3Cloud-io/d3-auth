import * as client from 'openid-client';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { AUDIT_EVENTS } from '../../src/audit/events.js';
import { alertRules, evaluateAlerts } from '../../src/audit/alerts.js';
import { effectiveAccess } from '../../src/authz/effective-roles.js';
import { authorize, Browser, discover, ISSUER, RP_CALLBACK, startHarness, USER, webClientConfig, type Harness } from './oidc-harness.js';

// AUTH-ADR-011: registration keys. The owner makes one, with fresh proof; a script holding it
// registers a web app from its manifest and gets the client secret back, with no trip to the
// console — and can do nothing else.

let h: Harness;
let config: client.Configuration;
let ownerId: string;

type Call = (path: string, body?: unknown) => Promise<Response>;

async function consoleSession(): Promise<Call> {
  const { browser } = await authorize(h, config, {}, new Browser(h.opFetch));
  const cookie = [...browser.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  return (path, body) =>
    h.opFetch(`${ISSUER}${path}`, {
      method: body === undefined ? 'GET' : 'POST',
      headers: {
        cookie,
        accept: 'application/json',
        'sec-fetch-site': 'same-origin',
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
}

/** A call the way a script makes one: a key, no cookie, no browser headers. */
const withKey = (token: string | undefined, method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Response> =>
  h.opFetch(`${ISSUER}${path}`, {
    method,
    headers: {
      accept: 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      ...headers,
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });

const manifest = (clientId: string, overrides: Record<string, unknown> = {}) => ({
  client_id: clientId,
  name: `Keyed ${clientId}`,
  client_type: 'confidential_web',
  redirect_uris: [RP_CALLBACK],
  post_logout_redirect_uris: ['https://rp.d3auth.test/'],
  roles: [
    { key: 'admin', display: 'Administrator' },
    { key: 'member', display: 'Member', default: true },
  ],
  ...overrides,
});

async function makeKey(call: Call, body: Record<string, unknown> = {}): Promise<{ token: string; id: string }> {
  const res = await call('/api/admin/registration-keys', { name: 'Test script', allowedHosts: ['*.d3auth.test'], ...body });
  expect(res.status).toBe(201);
  const made = (await res.json()) as { token: string; key: { id: string } };
  return { token: made.token, id: made.key.id };
}

beforeAll(async () => {
  h = await startHarness();
  config = await webClientConfig(h);
  ownerId = (await h.service.db.user.findUniqueOrThrow({ where: { email: USER.email } })).id;
  await h.service.db.user.update({ where: { id: ownerId }, data: { kind: 'owner' } });
});

afterAll(async () => {
  await h.service.db.app.deleteMany({ where: { clientId: { startsWith: 'keyed-' } } });
  await h.service.db.registrationKey.deleteMany();
  await h.close();
});

beforeEach(async () => {
  await h.service.db.throttleCounter.deleteMany();
  await h.service.db.app.deleteMany({ where: { clientId: { startsWith: 'keyed-' } } });
  await h.service.db.registrationKey.deleteMany();
  await h.service.db.user.update({ where: { id: ownerId }, data: { kind: 'owner', status: 'active' } });
});

describe('making a key', () => {
  it('is the owner’s, shows the token once, and keeps only its hash', async () => {
    const call = await consoleSession();
    const { token, id } = await makeKey(call);
    expect(token).toMatch(/^d3ak_[a-z0-9]{16}_[A-Za-z0-9_-]{43}$/);

    const row = await h.service.db.registrationKey.findUniqueOrThrow({ where: { id } });
    expect(row.secretHash).not.toContain(token.split('_').at(-1));
    expect(JSON.stringify(await (await call('/api/admin/registration-keys')).json())).not.toContain(token);
    expect(await h.service.db.auditEvent.count({ where: { event: AUDIT_EVENTS.registrationKeyCreated, targetId: id } })).toBe(1);

    await h.service.db.user.update({ where: { id: ownerId }, data: { kind: 'admin' } });
    expect((await call('/api/admin/registration-keys')).status).toBe(403);
  });

  it('refuses a host list that would reach the whole internet', async () => {
    const call = await consoleSession();
    const res = await call('/api/admin/registration-keys', { name: 'Too wide', allowedHosts: ['*.test'] });
    expect(res.status).toBe(400);
    const res2 = await call('/api/admin/registration-keys', { name: 'Nothing', allowedHosts: [] });
    expect(res2.status).toBe(400);
  });
});

describe('registering with a key', () => {
  it('registers the app, hands back a secret that signs people in, and grants the owner', async () => {
    const call = await consoleSession();
    const { token } = await makeKey(call);

    const res = await withKey(token, 'PUT', '/api/register/apps/keyed-one', manifest('keyed-one'));
    expect(res.status).toBe(201);
    const body = (await res.json()) as { created: boolean; secret: string; grantedOwner: string[]; app: { registeredByKey: { name: string } | null } };
    expect(body.created).toBe(true);
    expect(body.grantedOwner).toEqual(['admin']);
    expect(body.app.registeredByKey?.name).toBe('Test script');
    expect(await effectiveAccess(h.service.db, { userId: ownerId, clientId: 'keyed-one' })).toMatchObject({ hasGrant: true, roles: ['admin'] });

    // The secret it answered with is the one the provider checks: a full sign-in and code exchange.
    const keyed = await discover(h, 'keyed-one', client.ClientSecretBasic(body.secret));
    const flow = await authorize(h, keyed);
    const tokens = await client.authorizationCodeGrant(keyed, flow.callback, { pkceCodeVerifier: flow.verifier, expectedState: flow.state, expectedNonce: flow.nonce });
    expect(tokens.claims()?.sub).toBe(ownerId);

    const audit = await h.service.db.auditEvent.findFirstOrThrow({ where: { event: AUDIT_EVENTS.appRegistered }, orderBy: { id: 'desc' } });
    expect(audit.actorUserId).toBe(ownerId);
    expect(audit.detail).toMatchObject({ clientId: 'keyed-one', via: 'registration_key', keyName: 'Test script' });
  });

  it('is idempotent: the same manifest again changes nothing and shows no secret', async () => {
    const { token } = await makeKey(await consoleSession());
    expect((await withKey(token, 'PUT', '/api/register/apps/keyed-two', manifest('keyed-two'))).status).toBe(201);
    const again = await withKey(token, 'PUT', '/api/register/apps/keyed-two', manifest('keyed-two'));
    expect(again.status).toBe(200);
    const body = (await again.json()) as { created: boolean; secret?: string; diff: { changed: unknown[] } };
    expect(body.created).toBe(false);
    expect(body.secret).toBeUndefined();
    expect(body.diff.changed).toEqual([]);
  });

  it('updates an app it registered, and rotates its secret', async () => {
    const { token } = await makeKey(await consoleSession());
    await withKey(token, 'PUT', '/api/register/apps/keyed-three', manifest('keyed-three'));
    const updated = await withKey(token, 'PUT', '/api/register/apps/keyed-three', manifest('keyed-three', { name: 'Renamed' }));
    expect(updated.status).toBe(200);
    expect(((await updated.json()) as { app: { name: string } }).app.name).toBe('Renamed');

    const rotated = await withKey(token, 'POST', '/api/register/apps/keyed-three/secret');
    expect(rotated.status).toBe(200);
    const { secret } = (await rotated.json()) as { secret: string };
    expect(secret.length).toBeGreaterThan(30);
    const sheet = (await (await withKey(token, 'GET', '/api/register/apps/keyed-three')).json()) as { connection: { rows: { id: string; value: unknown }[] } };
    expect(sheet.connection.rows.find((row) => row.id === 'client_secret')?.value).toBeNull();
  });

  it('says which key it is', async () => {
    const { token } = await makeKey(await consoleSession());
    const res = await withKey(token, 'GET', '/api/register');
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ issuer: ISSUER, key: { name: 'Test script', allowedHosts: ['*.d3auth.test'] } });
  });
});

describe('what a key cannot do', () => {
  it('cannot register an address off its host list', async () => {
    const { token } = await makeKey(await consoleSession());
    const res = await withKey(token, 'PUT', '/api/register/apps/keyed-off', manifest('keyed-off', { home_url: 'https://elsewhere.example.com' }));
    expect(res.status).toBe(403);
    expect(res.headers.get('content-type')).toContain('application/problem+json');
    const problem = (await res.json()) as { code: string; problems: { field: string }[] };
    expect(problem.code).toBe('outside_hosts');
    expect(problem.problems.map((one) => one.field)).toEqual(['home_url']);
    expect(await h.service.db.app.count({ where: { clientId: 'keyed-off' } })).toBe(0);
  });

  it('cannot register a native app', async () => {
    const { token } = await makeKey(await consoleSession());
    const res = await withKey(
      token,
      'PUT',
      '/api/register/apps/keyed-native',
      manifest('keyed-native', { client_type: 'public_native', redirect_uris: ['com.example.keyed:/cb'], post_logout_redirect_uris: [] }),
    );
    expect(res.status).toBe(403);
  });

  it('cannot touch an app registered in the console', async () => {
    const { token } = await makeKey(await consoleSession());
    const res = await withKey(token, 'PUT', '/api/register/apps/web-app', manifest('web-app'));
    expect(res.status).toBe(403);
    expect(((await res.json()) as { code: string }).code).toBe('not_managed');
    expect((await withKey(token, 'POST', '/api/register/apps/web-app/secret')).status).toBe(403);
    expect((await withKey(token, 'GET', '/api/register/apps/web-app')).status).toBe(403);
  });

  it('never takes a role away from somebody who holds it', async () => {
    const { token } = await makeKey(await consoleSession());
    await withKey(token, 'PUT', '/api/register/apps/keyed-roles', manifest('keyed-roles'));
    const res = await withKey(token, 'PUT', '/api/register/apps/keyed-roles', manifest('keyed-roles', { roles: [{ key: 'member', display: 'Member' }] }));
    expect(res.status).toBe(409);
    expect(((await res.json()) as { code: string }).code).toBe('roles_in_use');
    expect(await effectiveAccess(h.service.db, { userId: ownerId, clientId: 'keyed-roles' })).toMatchObject({ roles: ['admin'] });
  });

  it('cannot use the console API', async () => {
    const { token } = await makeKey(await consoleSession());
    expect((await withKey(token, 'GET', '/api/admin/apps')).status).toBe(401);
    expect((await withKey(token, 'GET', '/api/admin/people')).status).toBe(401);
  });

  it('is refused from a web page on another origin', async () => {
    const { token } = await makeKey(await consoleSession());
    const res = await withKey(token, 'GET', '/api/register', undefined, { origin: 'https://evil.example.com' });
    expect(res.status).toBe(403);
  });
});

describe('a key that stops working', () => {
  it('without a key, or with a wrong one, nothing happens and the refusal is audited', async () => {
    const { token } = await makeKey(await consoleSession());
    expect((await withKey(undefined, 'GET', '/api/register')).status).toBe(401);
    const wrong = `${token.slice(0, -4)}AAAA`;
    expect((await withKey(wrong, 'GET', '/api/register')).status).toBe(401);
    expect((await withKey('d3ak_nonsense', 'GET', '/api/register')).status).toBe(401);
    const refused = await h.service.db.auditEvent.findMany({ where: { event: AUDIT_EVENTS.registrationKeyRefused }, orderBy: { id: 'desc' }, take: 2 });
    expect(refused.map((row) => (row.detail as { reason: string }).reason).sort()).toEqual(['malformed', 'unknown']);
    expect(JSON.stringify(refused.map((row) => row.detail))).not.toContain(wrong);
  });

  it('is throttled after repeated refusals', async () => {
    const { token } = await makeKey(await consoleSession());
    const wrong = `${token.slice(0, -4)}AAAA`;
    let last = 0;
    for (let attempt = 0; attempt < 6; attempt += 1) last = (await withKey(wrong, 'GET', '/api/register')).status;
    expect(last).toBe(429);
  });

  it('when revoked, expired, or its owner is no longer the owner', async () => {
    const call = await consoleSession();
    const { token, id } = await makeKey(call);
    expect((await withKey(token, 'GET', '/api/register')).status).toBe(200);

    await h.service.db.registrationKey.update({ where: { id }, data: { expiresAt: new Date(Date.now() - 1000) } });
    expect((await withKey(token, 'GET', '/api/register')).status).toBe(401);
    await h.service.db.registrationKey.update({ where: { id }, data: { expiresAt: null } });

    await h.service.db.user.update({ where: { id: ownerId }, data: { kind: 'admin' } });
    expect((await withKey(token, 'GET', '/api/register')).status).toBe(401);
    await h.service.db.user.update({ where: { id: ownerId }, data: { kind: 'owner' } });
    await h.service.db.throttleCounter.deleteMany();
    expect((await withKey(token, 'GET', '/api/register')).status).toBe(200);

    expect((await call(`/api/admin/registration-keys/${id}/revoke`, {})).status).toBe(200);
    expect((await withKey(token, 'GET', '/api/register')).status).toBe(401);
    expect(await h.service.db.auditEvent.count({ where: { event: AUDIT_EVENTS.registrationKeyRevoked, targetId: id } })).toBe(1);
  });
});

describe('the alert', () => {
  it('tells the alert recipients a key was made and used', async () => {
    const { token } = await makeKey(await consoleSession());
    await withKey(token, 'PUT', '/api/register/apps/keyed-alert', manifest('keyed-alert'));

    const sent: { subject: string; text: string }[] = [];
    const rules = alertRules({ backupsConfigured: false }).filter((rule) => rule.name === 'registration_key_used');
    await h.service.db.auditEvent.deleteMany({ where: { event: AUDIT_EVENTS.alertSent, detail: { path: ['rule'], equals: 'registration_key_used' } } });
    const fired = await evaluateAlerts({
      db: h.service.db,
      mail: {
        send: (message: { subject: string; text: string }) => {
          sent.push(message);
          return Promise.resolve({ delivered: true });
        },
      } as never,
      settings: { alerts: () => Promise.resolve({ recipients: ['owner@example.com'] }) },
      logger: { warn: () => undefined, error: () => undefined } as never,
      operatorDisplayName: 'Test',
      rules,
    });
    expect(fired).toEqual(['registration_key_used']);
    expect(sent[0]?.text).toContain('keyed-alert registered with key "Test script"');
    expect(sent[0]?.text).toContain('key "Test script" made');
  });
});
