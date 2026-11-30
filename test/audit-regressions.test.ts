import crypto from "node:crypto";
import fs from "node:fs/promises";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { decodeJwt } from "jose";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { parseConfig, type AppConfig } from "../src/config.js";
import type { Logger } from "../src/logger.js";
import { createSigningKeys, type SigningKeys } from "../src/oidc/keys.js";
import { createTotpCode, MfaStore } from "../src/oidc/mfa.js";
import { PasskeyCredentialConflictError, PasskeyStore } from "../src/oidc/passkeys.js";
import { PasswordStore } from "../src/oidc/passwords.js";
import { createCodeChallenge } from "../src/oidc/pkce.js";

const silentLogger: Logger = {
  info: () => {},
  warn: () => {},
  error: () => {},
  verbose: () => {}
};

function baseConfig(tenantOverrides: Partial<AppConfig["tenants"][number]> = {}): AppConfig {
  return parseConfig({
    port: 3000,
    baseUrl: "http://127.0.0.1:3000",
    verbose: false,
    tokenLifetimeSeconds: 3600,
    refreshTokenLifetimeSeconds: 86400,
    rotateRefreshTokens: true,
    tenants: [
      {
        tenantId: "common",
        displayName: "Default Tenant",
        secure: true,
        enableSessions: true,
        sessionLifetimeSeconds: 3600,
        clients: [
          {
            clientId: "local-app",
            clientSecret: "local-secret",
            redirectUris: ["http://app.test/callback"],
            allowedScopes: ["openid", "profile", "email", "offline_access"],
            enabled: true
          }
        ],
        devices: [],
        users: [
          {
            sub: "user-1",
            name: "Alice Example",
            email: "alice@example.test",
            preferred_username: "alice@example.test",
            roles: ["reader"],
            claims: { sub: "spoofed-sub", tid: "spoofed-tid", dept: "engineering" }
          }
        ],
        ...tenantOverrides
      }
    ]
  });
}

function authorizeQuery(overrides: Record<string, string> = {}) {
  return {
    response_type: "code",
    client_id: "local-app",
    redirect_uri: "http://app.test/callback",
    scope: "openid profile email",
    state: "state-1",
    nonce: "nonce-1",
    ...overrides
  };
}

function extractInputValue(html: string, name: string): string {
  const match = new RegExp(`name="${name}" value="([^"]+)"`).exec(html);
  if (!match) throw new Error(`Input ${name} not found`);
  return match[1].replaceAll("&quot;", "\"").replaceAll("&amp;", "&");
}

function extractScriptString(html: string, name: string): string {
  const match = new RegExp(`const ${name} = "([^"]+)"`).exec(html);
  if (!match) throw new Error(`Script string ${name} not found`);
  return match[1];
}

function extractSecret(html: string): string {
  const match = /<div class="secret">([^<]+)<\/div>/.exec(html);
  if (!match) throw new Error("TOTP secret not found");
  return match[1];
}

function encodeCborBytes(bytes: Buffer): Buffer {
  if (bytes.length < 24) return Buffer.concat([Buffer.from([0x40 | bytes.length]), bytes]);
  if (bytes.length < 256) return Buffer.concat([Buffer.from([0x58, bytes.length]), bytes]);
  const header = Buffer.alloc(3);
  header[0] = 0x59;
  header.writeUInt16BE(bytes.length, 1);
  return Buffer.concat([header, bytes]);
}

function encodeCborText(text: string): Buffer {
  const bytes = Buffer.from(text, "utf8");
  return Buffer.concat([Buffer.from([0x60 | bytes.length]), bytes]);
}

function encodeCborInt(value: number): Buffer {
  if (value >= 0) return Buffer.from([value]);
  return Buffer.from([0x20 | (-1 - value)]);
}

function createTestPasskeyCredential(rpId: string, origin: string) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
  const x = Buffer.from(jwk.x, "base64url");
  const y = Buffer.from(jwk.y, "base64url");
  // COSE EC2 P-256 map: { 1: 2, 3: -7, -1: 1, -2: x, -3: y }
  const publicKeyCose = Buffer.concat([
    Buffer.from([0xa5]),
    encodeCborInt(1), encodeCborInt(2),
    encodeCborInt(3), encodeCborInt(-7),
    encodeCborInt(-1), encodeCborInt(1),
    encodeCborInt(-2), encodeCborBytes(x),
    encodeCborInt(-3), encodeCborBytes(y)
  ]);
  const credentialId = crypto.randomBytes(16);
  const rpIdHash = crypto.createHash("sha256").update(rpId).digest();

  return {
    credentialId: credentialId.toString("base64url"),
    publicKeyCose: publicKeyCose.toString("base64url"),
    createRegistrationPayload(challenge: string) {
      const clientDataJSON = Buffer.from(JSON.stringify({
        type: "webauthn.create",
        challenge,
        origin
      }), "utf8");
      const credIdLen = Buffer.alloc(2);
      credIdLen.writeUInt16BE(credentialId.length, 0);
      const authData = Buffer.concat([
        rpIdHash,
        Buffer.from([0x45]), // UP (0x01) | UV (0x04) | AT (0x40)
        Buffer.alloc(4), // counter = 0
        Buffer.alloc(16), // AAGUID
        credIdLen,
        credentialId,
        publicKeyCose
      ]);
      // CBOR map { "authData": authData }
      const attestationObject = Buffer.concat([
        Buffer.from([0xa1]),
        encodeCborText("authData"),
        encodeCborBytes(authData)
      ]);
      return {
        id: credentialId.toString("base64url"),
        rawId: credentialId.toString("base64url"),
        response: {
          clientDataJSON: clientDataJSON.toString("base64url"),
          attestationObject: attestationObject.toString("base64url")
        }
      };
    },
    createAssertionPayload(challenge: string, flags: number) {
      const clientDataJSON = Buffer.from(JSON.stringify({
        type: "webauthn.get",
        challenge,
        origin
      }), "utf8");
      const authData = Buffer.concat([
        rpIdHash,
        Buffer.from([flags]),
        Buffer.alloc(4)
      ]);
      const signed = Buffer.concat([authData, crypto.createHash("sha256").update(clientDataJSON).digest()]);
      const signature = crypto.sign("sha256", signed, privateKey);
      return {
        id: credentialId.toString("base64url"),
        rawId: credentialId.toString("base64url"),
        response: {
          clientDataJSON: clientDataJSON.toString("base64url"),
          authenticatorData: authData.toString("base64url"),
          signature: signature.toString("base64url")
        }
      };
    }
  };
}

describe("audit security and reliability regressions", () => {
  let keys: SigningKeys;
  const tempDirs: string[] = [];

  function createTempPasswordStore(entries: Array<[string, string, string]>): PasswordStore {
    const dir = mkdtempSync(path.join(os.tmpdir(), "az-oidc-mock-audit-pw-"));
    tempDirs.push(dir);
    const store = new PasswordStore(path.join(dir, "passwd"));
    for (const [tenantId, userSub, password] of entries) {
      store.setPassword(tenantId, userSub, password);
    }
    return store;
  }

  beforeAll(async () => {
    keys = await createSigningKeys();
  });

  afterAll(() => {
    for (const dir of tempDirs) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("blocks token confusion across passkey auth, MFA challenge, passkey setup, and session cookies", async () => {
    const passwordStore = createTempPasswordStore([["common", "user-1", "secret-pass"]]);
    const passkeyStore = new PasskeyStore();
    passkeyStore.add({
      tenantId: "common",
      userSub: "user-1",
      credentialId: "cred-1",
      publicKeyCose: "dummy",
      counter: 0
    });
    const mfaStore = new MfaStore();
    const sessionSecret = "0123456789abcdef0123456789abcdef";
    const app = createApp({
      config: baseConfig({ passkeysEnabled: true, twoFactorMandatory: true }),
      keys,
      logger: silentLogger,
      passwordStore,
      passkeyStore,
      mfaStore,
      sessionSecret
    });

    // 1. Obtain unauthenticated passkey authenticationToken
    const authOpts = await request(app)
      .post("/common/passkeys/authenticate/options")
      .send({ ...authorizeQuery(), username: "alice@example.test" })
      .expect(200);
    const authToken = authOpts.body.authenticationToken as string;
    expect(authToken).toBeTruthy();

    // Fetch a valid CSRF token for /common/login
    const loginPage = await request(app).get("/common/oauth2/v2.0/authorize").query(authorizeQuery()).expect(200);
    const csrfToken = extractInputValue(loginPage.text, "csrf_token");
    const csrfCookie = (loginPage.headers["set-cookie"] as string[])[0].split(";", 1)[0];

    // 1a. Replaying authenticationToken as passkey_challenge with passkey_action=continue must fail (401)
    await request(app)
      .post("/common/login")
      .set("cookie", csrfCookie)
      .type("form")
      .send({
        ...authorizeQuery(),
        csrf_token: csrfToken,
        passkey_challenge: authToken,
        passkey_action: "continue"
      })
      .expect(401);

    // 1b. Replaying authenticationToken as mfa_challenge must fail (401)
    await request(app)
      .post("/common/login")
      .set("cookie", csrfCookie)
      .type("form")
      .send({
        ...authorizeQuery(),
        csrf_token: csrfToken,
        mfa_challenge: authToken,
        mfa_action: "continue"
      })
      .expect(401);

    // 1c. Replaying authenticationToken to /passkeys/register/options must fail (400)
    await request(app)
      .post("/common/passkeys/register/options")
      .send({ passkey_challenge: authToken })
      .expect(400);

    // 1d. Replaying authenticationToken as session cookie must not authenticate
    const sessionAttempt = await request(app)
      .get("/common/oauth2/v2.0/authorize")
      .set("cookie", `az_oidc_mock_common=${encodeURIComponent(authToken)}`)
      .query(authorizeQuery())
      .expect(200);
    expect(sessionAttempt.text).toContain("Sign in");

    // 2. Obtain a real MFA challenge after password login
    const mfaPage = await request(app)
      .post("/common/login")
      .set("cookie", csrfCookie)
      .type("form")
      .send({
        ...authorizeQuery(),
        csrf_token: csrfToken,
        username: "alice@example.test",
        password: "secret-pass"
      })
      .expect(200);
    const mfaChallenge = extractInputValue(mfaPage.text, "mfa_challenge");

    // 2a. Replaying mfa_challenge as passkey_challenge with continue must fail (401)
    await request(app)
      .post("/common/login")
      .set("cookie", csrfCookie)
      .type("form")
      .send({
        ...authorizeQuery(),
        csrf_token: csrfToken,
        passkey_challenge: mfaChallenge,
        passkey_action: "continue"
      })
      .expect(401);

    // 2b. Replaying mfa_challenge as session cookie must not authenticate
    const mfaAsSession = await request(app)
      .get("/common/oauth2/v2.0/authorize")
      .set("cookie", `az_oidc_mock_common=${encodeURIComponent(mfaChallenge)}`)
      .query(authorizeQuery())
      .expect(200);
    expect(mfaAsSession.text).toContain("Sign in");
  });

  it("escapes inline script JSON to prevent reflected XSS via state on passkey login pages", async () => {
    const app = createApp({
      config: baseConfig({ passkeysEnabled: true }),
      keys,
      logger: silentLogger
    });

    const payload = "</script><script>window.__xss=1</script>";
    const page = await request(app)
      .get("/common/oauth2/v2.0/authorize")
      .query(authorizeQuery({ state: payload }))
      .expect(200);

    expect(page.text).not.toContain("</script><script>window.__xss=1</script>");
    expect(page.text).toContain("\\u003c/script\\u003e");
  });

  it("rejects open redirects on logout while allowing registered client origins and relative paths", async () => {
    const app = createApp({ config: baseConfig(), keys, logger: silentLogger });

    await request(app)
      .get("/common/oauth2/v2.0/logout")
      .query({ post_logout_redirect_uri: "https://evil.example/phish" })
      .expect(400);

    await request(app)
      .get("/common/oauth2/v2.0/logout")
      .query({ post_logout_redirect_uri: "//evil.example/phish" })
      .expect(400);

    await request(app)
      .get("/common/oauth2/v2.0/logout")
      .query({ post_logout_redirect_uri: "/\\evil.example/phish" })
      .expect(400);

    const allowedClient = await request(app)
      .get("/common/oauth2/v2.0/logout")
      .query({ post_logout_redirect_uri: "http://app.test/signed-out" })
      .expect(302);
    expect(allowedClient.header.location).toBe("http://app.test/signed-out");

    const allowedRelative = await request(app)
      .get("/common/oauth2/v2.0/logout")
      .query({ post_logout_redirect_uri: "/internal/admin" })
      .expect(302);
    expect(allowedRelative.header.location).toBe("/internal/admin");
  });

  it("rejects ID tokens on userinfo and prevents custom claims from overwriting reserved userinfo claims", async () => {
    const passwordStore = createTempPasswordStore([["common", "user-1", "secret-pass"]]);
    const app = createApp({ config: baseConfig(), keys, logger: silentLogger, passwordStore });
    const agent = request.agent(app);

    const loginPage = await agent.get("/common/oauth2/v2.0/authorize").query(authorizeQuery()).expect(200);
    const csrfToken = extractInputValue(loginPage.text, "csrf_token");
    const login = await agent
      .post("/common/login")
      .type("form")
      .send({ ...authorizeQuery(), csrf_token: csrfToken, username: "alice@example.test", password: "secret-pass" })
      .expect(302);
    const code = new URL(login.header.location).searchParams.get("code")!;

    const tokens = await request(app)
      .post("/common/oauth2/v2.0/token")
      .type("form")
      .send({
        grant_type: "authorization_code",
        client_id: "local-app",
        client_secret: "local-secret",
        code,
        redirect_uri: "http://app.test/callback"
      })
      .expect(200);

    expect(tokens.headers["cache-control"]).toBe("no-store");
    expect(tokens.headers["pragma"]).toBe("no-cache");

    // ID token must be rejected at /oidc/userinfo
    await request(app)
      .get("/common/oidc/userinfo")
      .set("authorization", `Bearer ${tokens.body.id_token}`)
      .expect(401);

    // Access token succeeds and reserved claims cannot be overwritten
    const userinfo = await request(app)
      .get("/common/oidc/userinfo")
      .set("authorization", `Bearer ${tokens.body.access_token}`)
      .expect(200);
    expect(userinfo.body.sub).toBe("user-1");
    expect(userinfo.body.tid).toBe("common");
    expect(userinfo.body.dept).toBe("engineering");
  });

  it("honors prompt=login and enforces mandatory 2FA on existing sessions", async () => {
    const passwordStore = createTempPasswordStore([["common", "user-1", "secret-pass"]]);
    let currentConfig = baseConfig({ twoFactorMandatory: false });
    const app = createApp({ config: () => currentConfig, keys, logger: silentLogger, passwordStore });
    const agent = request.agent(app);

    // Sign in without 2FA
    const loginPage = await agent.get("/common/oauth2/v2.0/authorize").query(authorizeQuery()).expect(200);
    const csrfToken = extractInputValue(loginPage.text, "csrf_token");
    await agent
      .post("/common/login")
      .type("form")
      .send({ ...authorizeQuery(), csrf_token: csrfToken, username: "alice@example.test", password: "secret-pass" })
      .expect(302);

    // prompt=login must bypass existing session and render login page
    const forcedLogin = await agent
      .get("/common/oauth2/v2.0/authorize")
      .query(authorizeQuery({ prompt: "login" }))
      .expect(200);
    expect(forcedLogin.text).toContain("Sign in");

    // prompt=none login is invalid_request
    const invalidPrompt = await agent
      .get("/common/oauth2/v2.0/authorize")
      .query(authorizeQuery({ prompt: "none login" }))
      .expect(302);
    expect(new URL(invalidPrompt.header.location).searchParams.get("error")).toBe("invalid_request");

    // Enabling twoFactorMandatory must force MFA even with an existing cookie session
    currentConfig = baseConfig({ twoFactorMandatory: true });
    const mfaStepUp = await agent
      .get("/common/oauth2/v2.0/authorize")
      .query(authorizeQuery())
      .expect(200);
    expect(mfaStepUp.text).toContain("Authenticator Code");
  });

  it("handles malformed cookies, malformed Basic Auth, empty token body, and array query params without 500/503", async () => {
    const app = createApp({ config: baseConfig(), keys, logger: silentLogger });

    // Malformed percent-encoding in unrelated cookie
    await request(app)
      .get("/common/oauth2/v2.0/authorize")
      .set("cookie", "other=%E0%A4%A")
      .query(authorizeQuery())
      .expect(200);

    // Malformed percent-encoding in Basic Auth -> 401 invalid_client (not 503)
    const badBasic = Buffer.from("%E0%A4%A:secret", "utf8").toString("base64");
    const basicRes = await request(app)
      .post("/common/oauth2/v2.0/token")
      .set("authorization", `Basic ${badBasic}`)
      .type("form")
      .send({ grant_type: "authorization_code" })
      .expect(401);
    expect(basicRes.body.error).toBe("invalid_client");

    // Empty body on POST /token -> 401 invalid_client (not 500)
    await request(app).post("/common/oauth2/v2.0/token").expect(401);

    // Duplicate query param (array) -> 400/302 invalid_request (not 500)
    const dupState = await request(app)
      .get("/common/oauth2/v2.0/authorize?response_type=code&client_id=local-app&redirect_uri=http%3A%2F%2Fapp.test%2Fcallback&scope=openid&state=a&state=b")
      .expect(302);
    expect(new URL(dupState.header.location).searchParams.get("error")).toBe("invalid_request");
  });

  it("rejects passkey credentialId takeover across users and fails closed on corrupt stores", async () => {
    const passkeyStore = new PasskeyStore();
    passkeyStore.add({
      tenantId: "common",
      userSub: "user-1",
      credentialId: "shared-cred-id",
      publicKeyCose: "dummy",
      counter: 0
    });
    expect(() =>
      passkeyStore.add({
        tenantId: "common",
        userSub: "user-2",
        credentialId: "shared-cred-id",
        publicKeyCose: "attacker",
        counter: 0
      })
    ).toThrow(PasskeyCredentialConflictError);

    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "az-oidc-mock-corrupt-"));
    try {
      const mfaPath = path.join(dir, "mfa.json");
      const passkeyPath = path.join(dir, "passkeys.json");
      await fs.writeFile(mfaPath, "{not-valid-json", "utf8");
      await fs.writeFile(passkeyPath, "{not-valid-json", "utf8");

      expect(() => new MfaStore(mfaPath).isEnrolled("common", "user-1")).toThrow();
      expect(() => new PasskeyStore(passkeyPath).isEnrolled("common", "user-1")).toThrow();

      // Partially corrupt arrays (valid JSON with malformed entry) must also fail closed
      await fs.writeFile(
        mfaPath,
        JSON.stringify([
          { tenantId: "common", userSub: "user-1", type: "totp", secret: "JBSWY3DPEHPK3PXP", createdAt: "2026-01-01T00:00:00.000Z" },
          { broken: true }
        ]),
        "utf8"
      );
      await fs.writeFile(
        passkeyPath,
        JSON.stringify([
          { tenantId: "common", userSub: "user-1", credentialId: "c1", publicKeyCose: "k", counter: 0, createdAt: "2026-01-01T00:00:00.000Z" },
          { broken: true }
        ]),
        "utf8"
      );
      expect(() => new MfaStore(mfaPath).isEnrolled("common", "user-1")).toThrow();
      expect(() => new PasskeyStore(passkeyPath).isEnrolled("common", "user-1")).toThrow();
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  it("validates tenantId characters and duplicate user subs in config", () => {
    const valid = baseConfig();
    expect(() =>
      parseConfig({
        ...valid,
        tenants: [{ ...valid.tenants[0], tenantId: "bad tenant" }]
      })
    ).toThrow();

    expect(() =>
      parseConfig({
        ...valid,
        tenants: [
          {
            ...valid.tenants[0],
            users: [
              valid.tenants[0].users[0],
              { ...valid.tenants[0].users[0], email: "other@example.test", preferred_username: "other@example.test" }
            ]
          }
        ]
      })
    ).toThrow(/Duplicate user sub/);
  });

  it("prevents admin self-lockout and allows clearing legacy clientSecret", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "az-oidc-mock-admin-audit-"));
    try {
      const verifier = "admin-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
      const adminCfg = parseConfig({
        ...baseConfig(),
        tenants: [
          ...baseConfig().tenants,
          {
            tenantId: "internal",
            displayName: "Internal Admin",
            secure: true,
            enableSessions: true,
            sessionLifetimeSeconds: 3600,
            clients: [
              {
                clientId: "internal-admin",
                redirectUris: ["http://127.0.0.1:3000/internal/admin/callback"],
                allowedScopes: ["openid", "profile", "email"],
                enabled: true
              }
            ],
            devices: [],
            users: [
              {
                sub: "admin-1",
                name: "Admin",
                email: "admin@example.test",
                preferred_username: "admin@example.test",
                roles: ["internal-admin"],
                claims: {}
              }
            ]
          }
        ]
      });
      const configPath = path.join(dir, "config.json");
      await fs.writeFile(configPath, `${JSON.stringify(adminCfg, null, 2)}\n`, "utf8");
      const passwordStore = new PasswordStore(path.join(dir, "passwd"));
      passwordStore.setPassword("internal", "admin-1", "admin-secret");
      let currentConfig = adminCfg;
      const app = createApp({
        config: () => currentConfig,
        keys,
        logger: silentLogger,
        passwordStore,
        configPath,
        onConfigSaved: (saved) => {
          currentConfig = saved;
        }
      });
      const agent = request.agent(app);

      const start = await agent.get("/internal/admin").expect(302);
      const authUrl = new URL(start.header.location);
      const loginPage = await agent.get(authUrl.pathname + authUrl.search).expect(200);
      const csrfToken = extractInputValue(loginPage.text, "csrf_token");
      const login = await agent
        .post("/internal/login")
        .type("form")
        .send({
          response_type: "code",
          client_id: "internal-admin",
          redirect_uri: "http://127.0.0.1:3000/internal/admin/callback",
          scope: "openid profile email",
          state: authUrl.searchParams.get("state") ?? "",
          code_challenge: authUrl.searchParams.get("code_challenge") ?? createCodeChallenge(verifier),
          code_challenge_method: "S256",
          csrf_token: csrfToken,
          username: "admin@example.test",
          password: "admin-secret"
        })
        .expect(302);
      await agent.get(new URL(login.header.location).pathname + new URL(login.header.location).search).expect(302);

      const api = await agent.get("/internal/admin/api/config").expect(200);
      const adminCsrf = api.body.csrfToken as string;

      // Deleting internal tenant must be rejected with 400
      const withoutInternal = {
        ...api.body.config,
        tenants: api.body.config.tenants.filter((t: { tenantId: string }) => t.tenantId !== "internal")
      };
      await agent
        .put("/internal/admin/api/config")
        .set("x-csrf-token", adminCsrf)
        .send({ config: withoutInternal })
        .expect(400);

      // Clearing legacy clientSecret must remove it instead of restoring it
      const clearedSecret = {
        ...api.body.config,
        tenants: api.body.config.tenants.map((t: AppConfig["tenants"][number]) =>
          t.tenantId === "common"
            ? { ...t, clients: t.clients.map((c) => ({ ...c, clientSecret: "" })) }
            : t
        )
      };
      await agent
        .put("/internal/admin/api/config")
        .set("x-csrf-token", adminCsrf)
        .send({ config: clearedSecret })
        .expect(200);
      expect(currentConfig.tenants[0].clients[0].clientSecret).toBeUndefined();
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  it("blocks overwriting an already-enrolled TOTP secret via mfa_action=setup", async () => {
    const passwordStore = createTempPasswordStore([["common", "user-1", "secret-pass"]]);
    const mfaStore = new MfaStore();
    const originalSecret = "JBSWY3DPEHPK3PXP";
    mfaStore.enrollTotp("common", "user-1", originalSecret);

    const app = createApp({
      config: baseConfig({ twoFactorEnabled: true }),
      keys,
      logger: silentLogger,
      passwordStore,
      mfaStore
    });
    const agent = request.agent(app);

    const loginPage = await agent.get("/common/oauth2/v2.0/authorize").query(authorizeQuery()).expect(200);
    const csrfToken = extractInputValue(loginPage.text, "csrf_token");

    const verifyPage = await agent
      .post("/common/login")
      .type("form")
      .send({
        ...authorizeQuery(),
        csrf_token: csrfToken,
        username: "alice@example.test",
        password: "secret-pass"
      })
      .expect(200);
    const mfaChallenge = extractInputValue(verifyPage.text, "mfa_challenge");

    // Attempting mfa_action=setup on an enrolled account must be rejected with 401 and must not expose a new secret
    const overwriteAttempt = await agent
      .post("/common/login")
      .type("form")
      .send({
        ...authorizeQuery(),
        csrf_token: csrfToken,
        mfa_challenge: mfaChallenge,
        mfa_action: "setup"
      })
      .expect(401);
    expect(overwriteAttempt.text).not.toContain("otpauth://");
    expect(overwriteAttempt.text).toContain("Authenticator code is invalid");
  });

  it("allows UV-verified passkey login to satisfy acr=mfa and twoFactorMandatory, while rejecting UP-only and replayed assertions", async () => {
    const passkeyStore = new PasskeyStore();
    const cred = createTestPasskeyCredential("127.0.0.1", "http://127.0.0.1:3000");
    passkeyStore.add({
      tenantId: "common",
      userSub: "user-1",
      credentialId: cred.credentialId,
      publicKeyCose: cred.publicKeyCose,
      counter: 0
    });
    const app = createApp({
      config: baseConfig({ passkeysEnabled: true, twoFactorMandatory: true }),
      keys,
      logger: silentLogger,
      passkeyStore
    });
    const agent = request.agent(app);

    const optionsRes = await agent
      .post("/common/passkeys/authenticate/options")
      .send({ ...authorizeQuery({ acr_values: "mfa" }), username: "alice@example.test" })
      .expect(200);
    expect(optionsRes.body.publicKey.userVerification).toBe("required");

    // UP-only (0x01, UV=0) assertion must be rejected with 401
    await agent
      .post("/common/passkeys/authenticate")
      .send({
        authentication_token: optionsRes.body.authenticationToken,
        ...cred.createAssertionPayload(optionsRes.body.publicKey.challenge, 0x01)
      })
      .expect(401);

    // UP + UV (0x05) assertion succeeds and issues code with MFA ACR
    const uvAssertion = cred.createAssertionPayload(optionsRes.body.publicKey.challenge, 0x05);
    const authRes = await agent
      .post("/common/passkeys/authenticate")
      .send({
        authentication_token: optionsRes.body.authenticationToken,
        ...uvAssertion
      })
      .expect(200);

    // Replaying the same UV assertion must be rejected
    await agent
      .post("/common/passkeys/authenticate")
      .send({
        authentication_token: optionsRes.body.authenticationToken,
        ...uvAssertion
      })
      .expect(400);

    const code = new URL(authRes.body.redirect).searchParams.get("code")!;
    const tokens = await request(app)
      .post("/common/oauth2/v2.0/token")
      .type("form")
      .send({
        grant_type: "authorization_code",
        client_id: "local-app",
        client_secret: "local-secret",
        code,
        redirect_uri: "http://app.test/callback"
      })
      .expect(200);

    const idClaims = decodeJwt(tokens.body.id_token);
    expect(idClaims.auth_level).toBe("passkey");
    expect(idClaims.acr).toBe("urn:az-oidc-mock:acr:mfa");

    // Reusing the passkey session cookie on /authorize with acr_values=mfa must succeed without TOTP step-up
    const sessionAuthorize = await agent
      .get("/common/oauth2/v2.0/authorize")
      .query(authorizeQuery({ acr_values: "mfa", state: "state-2" }))
      .expect(302);
    expect(new URL(sessionAuthorize.header.location).searchParams.get("code")).toBeTruthy();
  });

  it("allows an existing user with enrolled MFA to enroll a passkey without MFA blocking it", async () => {
    const passwordStore = createTempPasswordStore([["common", "user-1", "secret-pass"]]);
    const mfaStore = new MfaStore();
    const passkeyStore = new PasskeyStore();
    const totpSecret = "JBSWY3DPEHPK3PXP";
    mfaStore.enrollTotp("common", "user-1", totpSecret);

    const app = createApp({
      config: baseConfig({ twoFactorEnabled: true, passkeysEnabled: true }),
      keys,
      logger: silentLogger,
      passwordStore,
      mfaStore,
      passkeyStore
    });
    const agent = request.agent(app);

    const loginPage = await agent.get("/common/oauth2/v2.0/authorize").query(authorizeQuery()).expect(200);
    const csrfToken = extractInputValue(loginPage.text, "csrf_token");

    // Step 1: password login triggers MFA verify
    const mfaPage = await agent
      .post("/common/login")
      .type("form")
      .send({ ...authorizeQuery(), csrf_token: csrfToken, username: "alice@example.test", password: "secret-pass" })
      .expect(200);
    const mfaChallenge = extractInputValue(mfaPage.text, "mfa_challenge");

    // Step 2: verifying TOTP leads to passkey enrollment page
    const passkeyPage = await agent
      .post("/common/login")
      .type("form")
      .send({
        ...authorizeQuery(),
        csrf_token: csrfToken,
        mfa_challenge: mfaChallenge,
        mfa_action: "verify",
        mfa_code: createTotpCode(totpSecret)
      })
      .expect(200);
    expect(passkeyPage.text).toContain("Set Up Passkey");
    const passkeyChallenge = extractScriptString(passkeyPage.text, "challenge");

    // Step 3: register a real passkey credential
    const regOpts = await agent
      .post("/common/passkeys/register/options")
      .send({ passkey_challenge: passkeyChallenge })
      .expect(200);
    const cred = createTestPasskeyCredential("127.0.0.1", "http://127.0.0.1:3000");
    const regRes = await agent
      .post("/common/passkeys/register")
      .send({
        registration_token: regOpts.body.registrationToken,
        ...cred.createRegistrationPayload(regOpts.body.publicKey.challenge)
      })
      .expect(200);

    expect(new URL(regRes.body.redirect).searchParams.get("code")).toBeTruthy();
    expect(mfaStore.isEnrolled("common", "user-1")).toBe(true);
    expect(passkeyStore.isEnrolled("common", "user-1")).toBe(true);
  });

  it("allows an existing user with an enrolled passkey to enroll TOTP MFA without passkey blocking it", async () => {
    const passwordStore = createTempPasswordStore([["common", "user-1", "secret-pass"]]);
    const mfaStore = new MfaStore();
    const passkeyStore = new PasskeyStore();
    const cred = createTestPasskeyCredential("127.0.0.1", "http://127.0.0.1:3000");
    passkeyStore.add({
      tenantId: "common",
      userSub: "user-1",
      credentialId: cred.credentialId,
      publicKeyCose: cred.publicKeyCose,
      counter: 0
    });

    const app = createApp({
      config: baseConfig({ twoFactorEnabled: true, passkeysEnabled: true }),
      keys,
      logger: silentLogger,
      passwordStore,
      mfaStore,
      passkeyStore
    });
    const agent = request.agent(app);

    const loginPage = await agent.get("/common/oauth2/v2.0/authorize").query(authorizeQuery()).expect(200);
    const csrfToken = extractInputValue(loginPage.text, "csrf_token");

    // Step 1: password login offers 2FA choice
    const choosePage = await agent
      .post("/common/login")
      .type("form")
      .send({ ...authorizeQuery(), csrf_token: csrfToken, username: "alice@example.test", password: "secret-pass" })
      .expect(200);
    const chooseChallenge = extractInputValue(choosePage.text, "mfa_challenge");

    // Step 2: start 2FA setup
    const setupPage = await agent
      .post("/common/login")
      .type("form")
      .send({
        ...authorizeQuery(),
        csrf_token: csrfToken,
        mfa_challenge: chooseChallenge,
        mfa_action: "setup"
      })
      .expect(200);
    const setupChallenge = extractInputValue(setupPage.text, "mfa_challenge");
    const secret = extractSecret(setupPage.text);

    // Step 3: complete TOTP enrollment -> login succeeds immediately (passkey already enrolled)
    const done = await agent
      .post("/common/login")
      .type("form")
      .send({
        ...authorizeQuery(),
        csrf_token: csrfToken,
        mfa_challenge: setupChallenge,
        mfa_action: "setup",
        mfa_code: createTotpCode(secret)
      })
      .expect(302);

    expect(new URL(done.header.location).searchParams.get("code")).toBeTruthy();
    expect(mfaStore.isEnrolled("common", "user-1")).toBe(true);
    expect(passkeyStore.isEnrolled("common", "user-1")).toBe(true);
  });
});
