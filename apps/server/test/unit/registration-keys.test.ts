import { describe, expect, it } from 'vitest';
import { parseManifest, type Manifest } from '../../src/admin/manifest.js';
import { appWithinHosts, checkManifestForKey, hostAllowed, parseToken, readHostPattern } from '../../src/admin/registration-keys.js';

// AUTH-ADR-011: what a registration key may register is decided by its host list, and nothing a
// manifest says can widen it.

const manifest = (overrides: Record<string, unknown> = {}): Manifest => {
  const result = parseManifest({
    client_id: 'notes',
    name: 'Notes',
    client_type: 'confidential_web',
    redirect_uris: ['https://notes.example.com/api/auth/oidc/callback'],
    post_logout_redirect_uris: ['https://notes.example.com/'],
    backchannel_logout_uri: 'https://notes.example.com/api/auth/oidc/backchannel-logout',
    home_url: 'https://notes.example.com',
    roles: [{ key: 'admin', display: 'Administrator' }],
    ...overrides,
  });
  if (!result.ok) throw new Error(JSON.stringify(result.problems));
  return result.manifest;
};

describe('reading a token', () => {
  it('splits a well-formed token into its lookup and secret', () => {
    const secret = 'a'.repeat(43);
    expect(parseToken(`d3ak_0123456789abcdef_${secret}`)).toEqual({ lookup: '0123456789abcdef', secret });
  });

  it.each([
    '',
    'd3ak_',
    'd3ak_0123456789abcdef_short',
    `d3ak_0123456789ABCDEF_${'a'.repeat(43)}`,
    `xxxx_0123456789abcdef_${'a'.repeat(43)}`,
    `d3ak_0123456789abcdef_${'a'.repeat(43)}x`,
  ])('refuses %j', (token) => {
    expect(parseToken(token)).toBeUndefined();
  });
});

describe('a host list entry', () => {
  it.each([
    ['notes.example.com', 'notes.example.com'],
    ['  Notes.Example.COM. ', 'notes.example.com'],
    ['*.example.com', '*.example.com'],
    ['*.apps.example.org', '*.apps.example.org'],
    ['localhost', 'localhost'],
  ])('accepts %j as %j', (raw, value) => {
    expect(readHostPattern(raw)).toEqual({ ok: true, value });
  });

  it.each(['', '*', '*.com', 'https://notes.example.com', 'notes.example.com/x', 'notes.example.com:443', 'a.*.example.com', 'com', '-bad.example.com'])(
    'refuses %j',
    (raw) => {
      expect(readHostPattern(raw).ok).toBe(false);
    },
  );
});

describe('matching a host', () => {
  it('matches exact hosts exactly', () => {
    expect(hostAllowed('notes.example.com', ['notes.example.com'])).toBe(true);
    expect(hostAllowed('evil-notes.example.com', ['notes.example.com'])).toBe(false);
  });

  it('matches a wildcard below the domain, not the domain or a look-alike', () => {
    expect(hostAllowed('notes.example.com', ['*.example.com'])).toBe(true);
    expect(hostAllowed('a.b.example.com', ['*.example.com'])).toBe(true);
    expect(hostAllowed('example.com', ['*.example.com'])).toBe(false);
    expect(hostAllowed('notexample.com', ['*.example.com'])).toBe(false);
    expect(hostAllowed('example.com.evil.com', ['*.example.com'])).toBe(false);
  });
});

describe('what a key may register', () => {
  it('allows a web app whose every address is on the list', () => {
    expect(checkManifestForKey(manifest(), ['*.example.com'])).toEqual([]);
  });

  it('names every address that is off the list, whichever field it is in', () => {
    const fields = checkManifestForKey(
      manifest({
        post_logout_redirect_uris: ['https://elsewhere.example.com/'],
        backchannel_logout_uri: 'https://hooks.example.com/logout',
        home_url: 'https://example.com',
      }),
      ['notes.example.com'],
    ).map((problem) => problem.field);
    expect(fields).toEqual(['post_logout_redirect_uris', 'backchannel_logout_uri', 'home_url']);
  });

  it('never registers a native app', () => {
    const native = manifest({ client_type: 'public_native', redirect_uris: ['notes://oauth/callback'], post_logout_redirect_uris: [], backchannel_logout_uri: undefined, home_url: undefined });
    expect(checkManifestForKey(native, ['*.example.com']).map((problem) => problem.field)).toContain('client_type');
  });

  it('may change an app only when all its addresses are still on the list', () => {
    const app = {
      redirectUris: ['https://notes.example.com/cb'],
      postLogoutRedirectUris: [],
      backchannelLogoutUri: null,
      homeUrl: 'https://notes.example.com',
    };
    expect(appWithinHosts(app, ['*.example.com'])).toBe(true);
    expect(appWithinHosts({ ...app, backchannelLogoutUri: 'https://other.example.org/x' }, ['*.example.com'])).toBe(false);
  });
});
