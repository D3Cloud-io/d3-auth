"""A FastAPI app that signs in with D3 Auth, using d3auth-client.

What it shows, in the order a request meets it:

- the *Sign in with D3 Auth* button only while the provider answers its health probe (REQ-102);
- authorization code + PKCE with state and nonce, kept in a signed session cookie by Authlib;
- the ID token verified against a pinned algorithm list, and the person known by (iss, sub) —
  never by email (REQ-093, REQ-094);
- roles read again from userinfo on every renewal (REQ-097);
- back-channel logout, idempotent by jti, ending this app's session for that person (REQ-098);
- RP-initiated logout back to the provider.

Tokens stay on the server. The browser holds a signed cookie with Authlib's sign-in state and one
random id; everything the provider issued is in `sessions`, which a real app keeps in its database.

Run it against the dev stack with `uvicorn main:app --port 4000` (see README.md).
"""

from __future__ import annotations

import html
import os
import secrets
from urllib.parse import urlencode

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

from d3auth_client import BackchannelHandler, D3AuthClient, SsoUnavailable, VerifiedLogout, identity_key
from d3auth_client.fastapi import backchannel_router

ISSUER = os.environ.get("D3AUTH_ISSUER", "http://localhost:3000")
CLIENT_ID = os.environ.get("D3AUTH_CLIENT_ID", "dev-web")
CLIENT_SECRET = os.environ.get("D3AUTH_CLIENT_SECRET", "dev-web-secret-for-localhost-only-000000")
BASE_URL = os.environ.get("BASE_URL", "http://localhost:4000").rstrip("/")
# Signs this app's own session cookie. Any long random value; set it in production.
SESSION_SECRET = os.environ.get("SESSION_SECRET") or secrets.token_urlsafe(32)

auth = D3AuthClient(issuer=ISSUER, client_id=CLIENT_ID, client_secret=CLIENT_SECRET, sso_mode="optional")

# This app's sessions, by a random id that is all the browser's cookie carries. A real app keeps
# these rows in its database; the example keeps them in memory so it needs none.
sessions: dict[str, dict] = {}


def end_session(logout: VerifiedLogout) -> None:
    """The provider says this person signed out: one session (sid) or all of theirs (sub only)."""
    for key, row in list(sessions.items()):
        if row["sub"] == logout.sub and (logout.sid is None or row["sid"] == logout.sid):
            del sessions[key]


app = FastAPI(title="D3 Auth FastAPI example")
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET, https_only=BASE_URL.startswith("https://"), same_site="lax")
app.include_router(backchannel_router(BackchannelHandler(issuer=ISSUER, client_id=CLIENT_ID, end_session=end_session)))


def signed_in(request: Request) -> dict | None:
    """This app's session for the person, unless the provider has since ended it."""
    return sessions.get(request.session.get("id", ""))


def page(body: str) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
        f"<title>FastAPI example</title><main><h1>FastAPI example</h1>{body}</main>"
    )


@app.get("/")
async def home(request: Request) -> HTMLResponse:
    me = signed_in(request)
    if me:
        roles = ", ".join(me["roles"]) or "none"
        return page(
            f"<p id=signed-in>Signed in as <strong>{html.escape(me['name'])}</strong>.</p>"
            f"<p>Account key: <code>{html.escape(me['key'])}</code><br>Roles here: {html.escape(roles)}</p>"
            "<p><a href=/refresh>Refresh roles</a> · <a href=/logout>Sign out</a></p>"
        )
    if not auth.healthy():
        # In `optional` mode the button simply is not offered; the app's own login would stand here.
        return page("<p>You are signed out. Sign-in with D3 Auth is unavailable right now.</p>")
    return page("<p>You are signed out.</p><p><a href=/login>Sign in with D3 Auth</a></p>")


@app.get("/login")
async def login(request: Request):
    try:
        return await auth.begin_sign_in(request, redirect_uri=f"{BASE_URL}/callback")
    except SsoUnavailable:
        return page("<p>Sign-in with D3 Auth is unavailable right now. Try again shortly.</p>")


@app.get("/callback")
async def callback(request: Request) -> RedirectResponse:
    session = await auth.complete_sign_in(request)
    claims = session.identity.claims
    key = secrets.token_urlsafe(32)
    sessions[key] = {
        "key": identity_key(session.identity),  # (iss, sub): what a local account links to
        "sub": session.identity.sub,
        "sid": session.sid,
        "name": claims.get("name") or claims.get("preferred_username") or session.identity.sub,
        "roles": list(session.identity.roles),
        "refresh_token": session.refresh_token,
        "id_token": session.id_token,
    }
    # A new id at sign-in, never the one from before it (session fixation).
    request.session.clear()
    request.session["id"] = key
    return RedirectResponse("/", status_code=303)


@app.get("/refresh")
async def refresh(request: Request) -> RedirectResponse:
    me = signed_in(request)
    if me and me.get("refresh_token"):
        renewed = await auth.refresh(me["refresh_token"])
        me.update(roles=list(renewed.identity.roles), refresh_token=renewed.refresh_token or me["refresh_token"])
    return RedirectResponse("/", status_code=303)


@app.get("/logout")
async def logout(request: Request) -> RedirectResponse:
    me = sessions.pop(request.session.get("id", ""), None) or {}
    request.session.clear()
    metadata = await auth.app.load_server_metadata()
    query = {"post_logout_redirect_uri": f"{BASE_URL}/", "client_id": CLIENT_ID}
    if me.get("id_token"):
        query["id_token_hint"] = me["id_token"]
    return RedirectResponse(f"{metadata['end_session_endpoint']}?{urlencode(query)}", status_code=303)


@app.get("/health")
async def health() -> dict[str, bool]:
    return {"ok": True}
