# iOS example

[`D3AuthSignIn.swift`](D3AuthSignIn.swift) signs in to D3 Auth from an iOS app (17 or later) as a
public native client, in one file with no dependencies. Add it to your target and:

```swift
let auth = D3AuthSignIn(D3AuthConfiguration(
    issuer: URL(string: "https://auth.d3cloud.io")!,
    clientID: "my-ios-app",
    redirectURI: URL(string: "io.d3cloud.myapp.auth:/callback")!
))

let session = try await auth.signIn()          // the browser sheet, then the code exchange
session.identity.key                           // "iss#sub": what to store, never the email
session.roles                                  // this app's roles, and only this app's

let renewed = try await auth.refresh(session.refreshToken!, previous: session)
```

What it does, and why:

- **`ASWebAuthenticationSession`, shared rather than ephemeral.** The sign-in happens in the system
  browser, where the person's D3 Auth session and passkeys already are. The app never sees a
  password. iOS asks once whether the app may use the D3 Auth address to sign in.
- **PKCE (S256), `state` and `nonce`**, and the redirect's `iss` checked (RFC 9207) before the code is
  spent.
- **The ID token verified**: ES256 only, whatever the header says; the key taken from the issuer's
  JWKS by `kid`; then `iss`, `aud`, `nonce` and `exp` (60 s of skew).
- **Renewal names no scope**, so it asks for exactly what was granted, then reads the roles again
  from `userinfo`: a grant can change between renewals.

It returns the refresh token and stores nothing. Keep it in the Keychain
(`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), and sign out by deleting it.

## Registering the app

In the console, **Apps → Add an app → Your own app**, and paste a manifest with `client_type`
`public_native`. A native client has no secret, and its redirect URI is a private-use scheme in
reverse-domain form, matched exactly:

```json
{
  "client_id": "my-ios-app",
  "name": "My iOS app",
  "client_type": "public_native",
  "redirect_uris": ["io.d3cloud.myapp.auth:/callback"],
  "post_logout_redirect_uris": [],
  "roles": [{ "key": "member", "display": "Member", "default": true }]
}
```

Then grant yourself access to it.

## Against the local dev stack

The simulator reaches the Mac's `localhost`, so `http://localhost:3000` works as the issuer. Plain
HTTP needs an App Transport Security exception for `localhost` in the app's `Info.plist`, for the dev
stack only. The dev seed has no native client: register one from the manifest above in the local console
(`http://localhost:3000`, signed in as `dev@example.com`).
