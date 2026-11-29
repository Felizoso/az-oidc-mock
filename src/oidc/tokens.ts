import { createLocalJWKSet, errors, jwtVerify, SignJWT, type JWTPayload } from "jose";
import type { AppConfig, MockClient, MockTenant, MockUser } from "../config.js";
import { tenantIssuer } from "../config.js";
import type { AuthContext } from "./auth-level.js";
import type { SigningKeys } from "./keys.js";

const RESERVED_CLAIMS = new Set([
  "iss",
  "aud",
  "iat",
  "nbf",
  "exp",
  "ver",
  "tid",
  "oid",
  "sub",
  "name",
  "preferred_username",
  "email",
  "roles",
  "scp",
  "nonce",
  "deviceid",
  "auth_level",
  "auth_original_level",
  "acr",
  "auth_time",
  "client_info"
]);

/**
 * Common input required to issue a mock Azure v2 token pair.
 */
export type TokenSetInput = {
  config: AppConfig;
  keys: SigningKeys;
  tenant: MockTenant;
  client: MockClient;
  user: MockUser;
  scope: string[];
  auth: AuthContext;
  acr?: string;
  nonce?: string;
  deviceId?: string;
  /** Epoch seconds of the last interactive authentication (OIDC Core `auth_time`). */
  authTime?: number;
};

export type AccessTokenVerification =
  | {
    ok: true;
    claims: JWTPayload;
  }
  | {
    ok: false;
    error: string;
    description: string;
  };

/**
 * Creates an Azure-style OIDC ID token for the selected mock user.
 */
export async function createIdToken(input: TokenSetInput): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const issuer = tenantIssuer(input.config, input.tenant.tenantId);

  // Standard OIDC/Azure claims are written first and cannot be overwritten by config claims.
  const claims: Record<string, unknown> = {
    iss: issuer,
    aud: input.client.clientId,
    iat: now,
    nbf: now,
    exp: now + input.config.tokenLifetimeSeconds,
    ver: "2.0",
    tid: input.tenant.tenantId,
    oid: input.user.sub,
    sub: input.user.sub,
    name: input.user.name,
    preferred_username: input.user.preferred_username,
    email: input.user.email,
    roles: input.user.roles,
    auth_level: input.auth.level,
    auth_original_level: input.auth.originalLevel,
    ...customClaims(input.user.claims)
  };

  if (input.nonce) {
    claims.nonce = input.nonce;
  }
  if (input.deviceId) {
    claims.deviceid = input.deviceId;
  }
  if (input.acr) {
    claims.acr = input.acr;
  }
  if (input.authTime !== undefined) {
    claims.auth_time = input.authTime;
  }

  return signJwt(claims, input.keys);
}

/**
 * Creates an Azure-style JWT access token for the selected mock user.
 */
export async function createAccessToken(input: TokenSetInput): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const issuer = tenantIssuer(input.config, input.tenant.tenantId);
  // Access tokens model Azure's scp claim while keeping configured custom claims additive only.
  return signJwt(
    {
      iss: issuer,
      aud: input.client.clientId,
      iat: now,
      nbf: now,
      exp: now + input.config.tokenLifetimeSeconds,
      ver: "2.0",
      tid: input.tenant.tenantId,
      oid: input.user.sub,
      sub: input.user.sub,
      name: input.user.name,
      preferred_username: input.user.preferred_username,
      scp: input.scope.filter((scope) => scope !== "openid").join(" "),
      roles: input.user.roles,
      auth_level: input.auth.level,
      auth_original_level: input.auth.originalLevel,
      ...(input.acr ? { acr: input.acr } : {}),
      ...(input.deviceId ? { deviceid: input.deviceId } : {}),
      ...customClaims(input.user.claims)
    },
    input.keys
  );
}

/**
 * Verifies a mock Azure-style access token against this process signing keys and tenant issuer.
 */
export async function verifyAccessToken(input: {
  config: AppConfig;
  keys: SigningKeys;
  tenant: MockTenant;
  token: string;
  audience?: string;
}): Promise<AccessTokenVerification> {
  try {
    // jose validates the signature, issuer, expiry, and optional audience before local checks.
    const { payload } = await jwtVerify(input.token, createLocalJWKSet(input.keys.jwks), {
      issuer: tenantIssuer(input.config, input.tenant.tenantId),
      ...(input.audience ? { audience: input.audience } : {})
    });

    // Local checks keep internal verification responses explicit and Azure-like.
    if (payload.ver !== "2.0") {
      return {
        ok: false,
        error: "invalid_token",
        description: "Token version is not supported"
      };
    }
    if (payload.tid !== input.tenant.tenantId) {
      return {
        ok: false,
        error: "invalid_token",
        description: "Token tenant does not match request tenant"
      };
    }
    if (typeof payload.sub !== "string" || payload.sub.length === 0) {
      return {
        ok: false,
        error: "invalid_token",
        description: "Token subject is missing"
      };
    }
    if (typeof payload.aud !== "string") {
      return {
        ok: false,
        error: "invalid_token",
        description: "Token audience is missing"
      };
    }
    if (typeof payload.scp !== "string") {
      return {
        ok: false,
        error: "invalid_token",
        description: "Token is not an access token"
      };
    }

    return { ok: true, claims: payload };
  } catch (error) {
    return {
      ok: false,
      error: "invalid_token",
      description: describeJwtVerificationError(error)
    };
  }
}

/**
 * Signs the provided claims with the process RSA signing key.
 */
function signJwt(claims: Record<string, unknown>, keys: SigningKeys): Promise<string> {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: keys.kid, typ: "JWT" })
    .sign(keys.privateKey);
}

/**
 * Removes custom claims that would otherwise overwrite protected JWT claims.
 */
export function customClaims(claims: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(claims).filter(([key]) => !RESERVED_CLAIMS.has(key))
  );
}

/**
 * Converts jose verification errors into stable OAuth error descriptions.
 */
function describeJwtVerificationError(error: unknown): string {
  if (error instanceof errors.JWTExpired) {
    return "Token is expired";
  }
  if (error instanceof errors.JWTClaimValidationFailed) {
    return `Token claim validation failed: ${error.claim}`;
  }
  if (error instanceof errors.JWSSignatureVerificationFailed) {
    return "Token signature is invalid";
  }
  if (error instanceof Error && error.message) {
    return error.message;
  }
  return "Token verification failed";
}
