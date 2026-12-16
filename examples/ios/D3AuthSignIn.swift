// Sign in with D3 Auth from an iOS app: a public native client (RFC 8252), no secret.
//
// One file, no dependencies beyond the SDK: AuthenticationServices for the browser sheet, CryptoKit
// for the ID token's signature. It does what the consumer contract (docs/consumer-contract.md) asks
// of every app:
//
// - authorization code + PKCE (S256), with `state` and `nonce`, in ASWebAuthenticationSession —
//   the system browser, so the person's D3 Auth session and passkeys are there, and this app never
//   sees a password;
// - the `iss` in the redirect checked (RFC 9207) before the code is spent;
// - the ID token verified: ES256 only (a pinned list, never `none`, never symmetric), the key from
//   the issuer's JWKS by `kid`, then `iss`, `aud`, `nonce` and `exp` with 60 s of skew;
// - the person known by (iss, sub) — never by email;
// - renewal that names no scope, so it asks for exactly what was granted.
//
// Keep the refresh token in the Keychain (kSecClassGenericPassword,
// kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly). This file hands it back and stores nothing.

import AuthenticationServices
import CryptoKit
import Foundation
import UIKit

public struct D3AuthConfiguration: Sendable {
    /// Where D3 Auth is, e.g. https://auth.d3cloud.io. No trailing slash.
    public var issuer: URL
    /// The public native client registered for this app.
    public var clientID: String
    /// A private-use scheme in reverse-domain form, registered exactly, e.g. io.d3cloud.example.auth:/callback
    public var redirectURI: URL
    public var scope = "openid profile email d3:roles offline_access"

    public init(issuer: URL, clientID: String, redirectURI: URL) {
        self.issuer = issuer
        self.clientID = clientID
        self.redirectURI = redirectURI
    }
}

public struct D3AuthIdentity: Sendable, Equatable {
    public let iss: String
    public let sub: String
    /// What to store on a local account. Both halves: two issuers can share a `sub`.
    public var key: String { "\(iss)#\(sub)" }
}

public struct D3AuthSession: Sendable {
    public let identity: D3AuthIdentity
    public let name: String?
    public let roles: [String]
    public let accessToken: String
    public let refreshToken: String?
    public let idToken: String
    public let expiresAt: Date
}

public enum D3AuthError: Error, Equatable {
    case cancelled
    case stateMismatch
    case wrongIssuer
    case provider(String)
    case badIDToken(String)
}

@MainActor
public final class D3AuthSignIn: NSObject, ASWebAuthenticationPresentationContextProviding {
    private let config: D3AuthConfiguration
    private let http: URLSession

    public init(_ config: D3AuthConfiguration, http: URLSession = .shared) {
        self.config = config
        self.http = http
    }

    // MARK: Sign in

    public func signIn() async throws -> D3AuthSession {
        let metadata = try await discover()
        let verifier = Self.random(32)
        let state = Self.random(16)
        let nonce = Self.random(16)

        var authorize = URLComponents(url: metadata.authorizationEndpoint, resolvingAgainstBaseURL: false)!
        authorize.queryItems = [
            .init(name: "response_type", value: "code"),
            .init(name: "client_id", value: config.clientID),
            .init(name: "redirect_uri", value: config.redirectURI.absoluteString),
            .init(name: "scope", value: config.scope),
            .init(name: "state", value: state),
            .init(name: "nonce", value: nonce),
            .init(name: "code_challenge", value: Self.base64url(Data(SHA256.hash(data: Data(verifier.utf8))))),
            .init(name: "code_challenge_method", value: "S256"),
        ]

        let callback = try await present(authorize.url!)
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        let value = { (name: String) in items.first { $0.name == name }?.value }

        guard value("state") == state else { throw D3AuthError.stateMismatch }
        // RFC 9207: a response that names another issuer is a mix-up, whatever it carries.
        guard value("iss") == config.issuer.absoluteString else { throw D3AuthError.wrongIssuer }
        if let error = value("error") { throw D3AuthError.provider(error) }
        guard let code = value("code") else { throw D3AuthError.provider("no code in the redirect") }

        let tokens = try await token(metadata, [
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": config.redirectURI.absoluteString,
            "client_id": config.clientID,
            "code_verifier": verifier,
        ])
        guard let idToken = tokens.idToken else { throw D3AuthError.badIDToken("missing") }
        let claims = try await verify(idToken, metadata: metadata, nonce: nonce)
        return session(tokens, idToken: idToken, claims: claims)
    }

    /// Renews the access token and reads the roles again: grants change between renewals.
    public func refresh(_ refreshToken: String, previous: D3AuthSession) async throws -> D3AuthSession {
        let metadata = try await discover()
        // No `scope`: RFC 6749 §6 reads its absence as "what was granted", which is all D3 Auth gives.
        let tokens = try await token(metadata, [
            "grant_type": "refresh_token",
            "refresh_token": refreshToken,
            "client_id": config.clientID,
        ])
        let userinfo = try await self.userinfo(metadata, accessToken: tokens.accessToken)
        guard userinfo["sub"] as? String == previous.identity.sub else {
            throw D3AuthError.provider("the renewed token belongs to someone else")
        }
        return D3AuthSession(
            identity: previous.identity,
            name: previous.name,
            roles: userinfo["roles"] as? [String] ?? [],
            accessToken: tokens.accessToken,
            refreshToken: tokens.refreshToken ?? refreshToken,
            idToken: tokens.idToken ?? previous.idToken,
            expiresAt: Date().addingTimeInterval(TimeInterval(tokens.expiresIn))
        )
    }

    // MARK: The browser sheet

    private func present(_ url: URL) async throws -> URL {
        let scheme = config.redirectURI.scheme!
        return try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme) { url, error in
                if let url { continuation.resume(returning: url); return }
                let cancelled = (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin
                continuation.resume(throwing: cancelled ? D3AuthError.cancelled : D3AuthError.provider(error?.localizedDescription ?? "no callback"))
            }
            // Shared, not ephemeral: the person's D3 Auth session and passkeys are the point.
            session.prefersEphemeralWebBrowserSession = false
            session.presentationContextProvider = self
            session.start()
        }
    }

    public nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated {
            UIApplication.shared.connectedScenes
                .compactMap { ($0 as? UIWindowScene)?.keyWindow }
                .first ?? ASPresentationAnchor()
        }
    }

    // MARK: The provider's documents

    private struct Metadata {
        let issuer: String
        let authorizationEndpoint: URL
        let tokenEndpoint: URL
        let userinfoEndpoint: URL
        let jwksURI: URL
    }

    private struct Tokens {
        let accessToken: String
        let refreshToken: String?
        let idToken: String?
        let expiresIn: Int
    }

    private func discover() async throws -> Metadata {
        let json = try await getJSON(config.issuer.appending(path: ".well-known/openid-configuration"))
        guard json["issuer"] as? String == config.issuer.absoluteString,
              let auth = (json["authorization_endpoint"] as? String).flatMap(URL.init(string:)),
              let token = (json["token_endpoint"] as? String).flatMap(URL.init(string:)),
              let userinfo = (json["userinfo_endpoint"] as? String).flatMap(URL.init(string:)),
              let jwks = (json["jwks_uri"] as? String).flatMap(URL.init(string:))
        else { throw D3AuthError.wrongIssuer }
        return Metadata(issuer: config.issuer.absoluteString, authorizationEndpoint: auth, tokenEndpoint: token, userinfoEndpoint: userinfo, jwksURI: jwks)
    }

    private func token(_ metadata: Metadata, _ form: [String: String]) async throws -> Tokens {
        var request = URLRequest(url: metadata.tokenEndpoint)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var body = URLComponents()
        body.queryItems = form.map { URLQueryItem(name: $0.key, value: $0.value) }
        // `+` means a space in a form body; percent-encode it so a value keeps its meaning.
        request.httpBody = body.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B").data(using: .utf8)
        let (data, _) = try await http.data(for: request)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
        if let error = json["error"] as? String { throw D3AuthError.provider(error) }
        guard let access = json["access_token"] as? String else { throw D3AuthError.provider("no access token") }
        return Tokens(
            accessToken: access,
            refreshToken: json["refresh_token"] as? String,
            idToken: json["id_token"] as? String,
            expiresIn: json["expires_in"] as? Int ?? 600
        )
    }

    private func userinfo(_ metadata: Metadata, accessToken: String) async throws -> [String: Any] {
        var request = URLRequest(url: metadata.userinfoEndpoint)
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let (data, _) = try await http.data(for: request)
        return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
    }

    private func getJSON(_ url: URL) async throws -> [String: Any] {
        let (data, _) = try await http.data(from: url)
        return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
    }

    // MARK: The ID token

    private func verify(_ jwt: String, metadata: Metadata, nonce: String) async throws -> [String: Any] {
        let parts = jwt.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3,
              let headerData = Self.unbase64url(parts[0]), let payloadData = Self.unbase64url(parts[1]),
              let signature = Self.unbase64url(parts[2]),
              let header = try JSONSerialization.jsonObject(with: headerData) as? [String: Any],
              let claims = try JSONSerialization.jsonObject(with: payloadData) as? [String: Any]
        else { throw D3AuthError.badIDToken("malformed") }

        // The pinned list: ES256 and nothing else, whatever the header asks for.
        guard header["alg"] as? String == "ES256", let kid = header["kid"] as? String else {
            throw D3AuthError.badIDToken("algorithm not allowed")
        }
        let keys = try await getJSON(metadata.jwksURI)["keys"] as? [[String: Any]] ?? []
        guard let jwk = keys.first(where: { $0["kid"] as? String == kid && $0["kty"] as? String == "EC" && $0["crv"] as? String == "P-256" }),
              let x = (jwk["x"] as? String).flatMap(Self.unbase64url), let y = (jwk["y"] as? String).flatMap(Self.unbase64url),
              let key = try? P256.Signing.PublicKey(rawRepresentation: x + y),
              let ecdsa = try? P256.Signing.ECDSASignature(rawRepresentation: signature),
              key.isValidSignature(ecdsa, for: Data("\(parts[0]).\(parts[1])".utf8))
        else { throw D3AuthError.badIDToken("signature") }

        let audience = (claims["aud"] as? String).map { [$0] } ?? (claims["aud"] as? [String] ?? [])
        let skew: TimeInterval = 60
        guard claims["iss"] as? String == metadata.issuer else { throw D3AuthError.badIDToken("iss") }
        guard audience.contains(config.clientID) else { throw D3AuthError.badIDToken("aud") }
        guard claims["nonce"] as? String == nonce else { throw D3AuthError.badIDToken("nonce") }
        guard let exp = claims["exp"] as? TimeInterval, Date().timeIntervalSince1970 < exp + skew else {
            throw D3AuthError.badIDToken("expired")
        }
        guard claims["sub"] is String else { throw D3AuthError.badIDToken("sub") }
        return claims
    }

    private func session(_ tokens: Tokens, idToken: String, claims: [String: Any]) -> D3AuthSession {
        D3AuthSession(
            identity: D3AuthIdentity(iss: claims["iss"] as! String, sub: claims["sub"] as! String),
            name: (claims["name"] ?? claims["preferred_username"]) as? String,
            roles: claims["roles"] as? [String] ?? [],
            accessToken: tokens.accessToken,
            refreshToken: tokens.refreshToken,
            idToken: idToken,
            expiresAt: Date().addingTimeInterval(TimeInterval(tokens.expiresIn))
        )
    }

    // MARK: Encoding

    private static func random(_ bytes: Int) -> String {
        var data = Data(count: bytes)
        _ = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, bytes, $0.baseAddress!) }
        return base64url(data)
    }

    private static func base64url(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private static func unbase64url(_ string: String) -> Data? {
        var s = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        s += String(repeating: "=", count: (4 - s.count % 4) % 4)
        return Data(base64Encoded: s)
    }
}
