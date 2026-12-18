import express, { Router, type NextFunction, type Request, type RequestHandler, type Response } from 'express';
import { AUDIT_EVENTS } from '../audit/events.js';
import { clientIp, type AuditWriter } from '../audit/writer.js';
import { GrantError, type Grants } from '../authz/grants.js';
import type { Throttle } from '../security/throttle.js';
import { AppError, type AppSummary, type Apps, type ViaKey } from './apps.js';
import { parseManifest } from './manifest.js';
import { connectionFor } from './presets/index.js';
import { appWithinHosts, checkManifestForKey, parseToken, TOKEN_PREFIX, type ActiveKey, type RegistrationKeys } from './registration-keys.js';

// The registration API (AUTH-ADR-011): what a registration key can do, and nothing else.
//
//   GET  /api/register                          which key this is, and what it may register
//   PUT  /api/register/apps/:clientId           register the manifest, or bring the app in line with it
//   GET  /api/register/apps/:clientId           the connection sheet, without a secret
//   POST /api/register/apps/:clientId/secret    a new client secret, shown once
//
// PUT is the whole idea: a deploy sends the app's manifest every time, the first one registers it
// and answers with the secret, and every later one is a no-op or an update. The manifest goes
// through `parseManifest` and `apps.register`/`apps.update` exactly as a pasted one does, so a key
// cannot register anything the console could not.
//
// Every refusal is RFC 9457 problem+json (the Bearer rule in console/problems.ts): the reason is in
// `code`, the sentence in `detail`, and manifest or host problems in `problems`.

export const REGISTER_API = '/api/register';

export interface RegisterDeps {
  issuer: string;
  apps: Apps;
  grants: Grants;
  keys: RegistrationKeys;
  throttle: Throttle;
  audit: AuditWriter;
}

const keyOf = (res: Response): ActiveKey => res.locals.registrationKey as ActiveKey;
const via = (key: ActiveKey): ViaKey => ({ id: key.id, name: key.name, lookup: key.lookup });

export function registerRouter({ issuer, apps, grants, keys, throttle, audit }: RegisterDeps): Router {
  const router = Router();
  const issuerOrigin = new URL(issuer).origin;
  const asJson = express.json({ limit: '16kb' });
  const body: RequestHandler = (req, res, next) => {
    asJson(req, res, (err: unknown) => {
      if (err) {
        res.status(400).json({ error: 'invalid_json', message: 'The body is not JSON, or is over 16 KB.' });
        return;
      }
      next();
    });
  };

  /**
   * A key in the Authorization header, or nothing happens. The throttle is checked before any
   * hashing (REQ-027), keyed by the token's lookup and the caller's address; a refusal is audited
   * with the lookup, never the token.
   */
  const requireKey: RequestHandler = (req, res, next) => {
    void (async () => {
      try {
        res.set('Cache-Control', 'no-store');
        // A key is for scripts and agents. A page on another origin holding one is refused.
        const origin = req.get('origin');
        if (origin !== undefined && origin !== issuerOrigin) {
          res.status(403).json({ error: 'cross_origin', message: 'Registration keys are not for use from a web page.' });
          return;
        }
        const header = req.get('authorization') ?? '';
        const token = /^Bearer\s+(\S+)$/i.exec(header)?.[1];
        if (!token?.startsWith(TOKEN_PREFIX)) {
          res
            .status(401)
            .set('WWW-Authenticate', 'Bearer realm="d3auth-register"')
            .json({ error: 'key_required', message: 'Send a registration key: Authorization: Bearer d3ak_…. The owner makes one in Settings.' });
          return;
        }

        const ip = clientIp(req);
        const throttleKeys = { account: `registration-key:${parseToken(token)?.lookup ?? 'malformed'}`, ip };
        const decision = await throttle.check(throttleKeys);
        if (!decision.allowed) {
          res.status(429).set('Retry-After', String(decision.retryAfterSeconds)).json({ error: 'throttled', message: 'Too many refused keys. Wait and try again.' });
          return;
        }

        const verified = await keys.verify(token);
        if (!verified.ok) {
          await throttle.recordFailure(throttleKeys);
          await audit.write({
            event: AUDIT_EVENTS.registrationKeyRefused,
            ip,
            userAgent: req.get('user-agent'),
            detail: { lookup: verified.lookup ?? null, reason: verified.reason },
          });
          res
            .status(401)
            .set('WWW-Authenticate', 'Bearer realm="d3auth-register", error="invalid_token"')
            .json({
              error: 'invalid_key',
              message:
                verified.reason === 'expired'
                  ? 'That registration key has expired. The owner can make a new one in Settings.'
                  : verified.reason === 'revoked'
                    ? 'That registration key was revoked.'
                    : 'That is not a registration key this system knows.',
            });
          return;
        }
        res.locals.registrationKey = verified.key;
        next();
      } catch (err) {
        next(err);
      }
    })();
  };

  /** Loads an app the key may act on, or answers why not. */
  async function managedApp(clientId: string, key: ActiveKey, res: Response): Promise<AppSummary | undefined> {
    const app = await apps.get(clientId);
    if (!app) {
      res.status(404).json({ error: 'not_found', message: `No app is registered with the client id "${clientId}".` });
      return undefined;
    }
    if (!app.registeredByKey) {
      res.status(403).json({
        error: 'not_managed',
        message: `${app.name} was registered in the console, so only the console can change it.`,
      });
      return undefined;
    }
    if (!appWithinHosts(app, key.allowedHosts)) {
      res.status(403).json({
        error: 'host_not_allowed',
        message: `${app.name} has addresses outside this key's hosts (${key.allowedHosts.join(', ')}), so this key cannot change it.`,
      });
      return undefined;
    }
    return app;
  }

  const handle =
    (run: (req: Request, res: Response) => Promise<void>): RequestHandler =>
    (req, res, next: NextFunction) => {
      void (async () => {
        try {
          await run(req, res);
        } catch (err) {
          if (err instanceof AppError) {
            const message =
              err.code === 'roles_in_use'
                ? 'That manifest removes a role somebody still holds. A registration key never takes access away: remove the role in the console.'
                : err.message;
            res.status(err.code === 'not_found' ? 404 : 409).json({ error: err.code, message, ...(err.code === 'roles_in_use' ? { blocking: err.detail } : {}) });
            return;
          }
          next(err);
        }
      })();
    };

  router.get(
    REGISTER_API,
    requireKey,
    (_req, res) => {
      const key = keyOf(res);
      res.json({ issuer, key: { name: key.name, lookup: key.lookup, allowedHosts: key.allowedHosts, expiresAt: key.expiresAt } });
    },
  );

  router.put<{ clientId: string }>(
    `${REGISTER_API}/apps/:clientId`,
    requireKey,
    body,
    handle(async (req, res) => {
      const key = keyOf(res);
      const clientId = (req.params as { clientId: string }).clientId;
      const parsed = parseManifest(req.body);
      if (!parsed.ok) {
        res.status(400).json({ error: 'invalid_manifest', message: 'That manifest has problems.', problems: parsed.problems });
        return;
      }
      const manifest = parsed.manifest;
      if (manifest.client_id !== clientId) {
        res.status(400).json({ error: 'client_id_mismatch', message: `The manifest is for "${manifest.client_id}", not "${clientId}".` });
        return;
      }
      const problems = checkManifestForKey(manifest, key.allowedHosts);
      if (problems.length > 0) {
        res.status(403).json({ error: 'outside_hosts', message: 'This key may not register that manifest.', problems });
        return;
      }

      const ip = clientIp(req);
      const userAgent = req.get('user-agent');
      const existing = await apps.get(clientId);

      if (!existing) {
        const created = await apps.register({ manifest, actorUserId: key.ownerId, viaKey: via(key), ip, userAgent });
        // The owner who made the key gets the app's first role, as they would registering it in
        // the console (ADR-007). Anybody else is granted in the console, as always.
        let grantedOwner: string[] | null = null;
        let grantProblem: string | null = null;
        const ownerRoles = manifest.roles.slice(0, 1).map((role) => role.key);
        try {
          await grants.set({ userId: key.ownerId, clientId, roles: ownerRoles, actorUserId: key.ownerId, ip });
          grantedOwner = ownerRoles;
        } catch (err) {
          if (!(err instanceof GrantError)) throw err;
          grantProblem = err.message;
        }
        res.status(201).json({
          created: true,
          app: created.app,
          // Shown once, here. Put it in the app now.
          secret: created.secret,
          connection: connectionFor(issuer, created.app, created.secret),
          grantedOwner,
          grantProblem,
        });
        return;
      }

      if (!(await managedApp(clientId, key, res))) return;
      // A key never confirms taking a role away from somebody: that is the console's question.
      const updated = await apps.update({ manifest, actorUserId: key.ownerId, viaKey: via(key), ip, userAgent });
      res.json({ created: false, app: updated.app, diff: updated.diff, connection: connectionFor(issuer, updated.app) });
    }),
  );

  router.get<{ clientId: string }>(
    `${REGISTER_API}/apps/:clientId`,
    requireKey,
    handle(async (req, res) => {
      const app = await managedApp((req.params as { clientId: string }).clientId, keyOf(res), res);
      if (!app) return;
      res.json({ app, connection: connectionFor(issuer, app) });
    }),
  );

  router.post<{ clientId: string }>(
    `${REGISTER_API}/apps/:clientId/secret`,
    requireKey,
    handle(async (req, res) => {
      const key = keyOf(res);
      const app = await managedApp((req.params as { clientId: string }).clientId, key, res);
      if (!app) return;
      const { secret } = await apps.rotateSecret({ clientId: app.clientId, actorUserId: key.ownerId, viaKey: via(key), ip: clientIp(req) });
      res.json({ secret, connection: connectionFor(issuer, app, secret) });
    }),
  );

  return router;
}
