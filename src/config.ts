import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import { ensurePrivateFilePermissions, writePrivateFileAtomically } from "./private-file.js";

const userSchema = z.object({
  sub: z.string().min(1),
  name: z.string().min(1),
  email: z.string().email(),
  preferred_username: z.string().min(1),
  roles: z.array(z.string()).default([]),
  claims: z.record(z.string(), z.unknown()).default({})
});

const sharedUserSchema = z.object({
  tenantId: z.string().min(1),
  userSub: z.string().min(1)
});

const deviceSchema = z.object({
  deviceId: z.string().min(1),
  displayName: z.string().min(1),
  enabled: z.boolean().default(true)
});

const namedClientSecretSchema = z.object({
  name: z.string().trim().min(1).max(32).regex(/^[A-Za-z0-9][A-Za-z0-9_-]*$/).transform((name) => name.toLowerCase()),
  secret: z.string().min(1)
});

const rotationAllowedNameSchema = z.string().trim().min(1).max(32)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_-]*$/)
  .transform((name) => name.toLowerCase());

const clientSchema = z.object({
  clientId: z.string().min(1),
  clientSecret: z.string().optional(),
  clientSecrets: z.array(namedClientSecretSchema).max(20).optional(),
  clientSecretLifetimeDays: z.number().int().min(1).max(3650).optional(),
  rotationAllowedNames: z.array(rotationAllowedNameSchema).max(20).optional(),
  redirectUris: z.array(z.string().url()).min(1),
  allowedScopes: z.array(z.string()).default(["openid", "profile", "email"]),
  enabled: z.boolean().default(true)
}).superRefine((client, ctx) => {
  const names = new Set<string>();
  const values = new Set<string>();
  if (client.clientSecret) {
    values.add(client.clientSecret);
  }
  for (const [index, credential] of (client.clientSecrets ?? []).entries()) {
    if (names.has(credential.name)) {
      ctx.addIssue({
        code: "custom",
        path: ["clientSecrets", index, "name"],
        message: `Duplicate client secret name: ${credential.name}`
      });
    }
    names.add(credential.name);
    if (values.has(credential.secret)) {
      ctx.addIssue({
        code: "custom",
        path: ["clientSecrets", index, "secret"],
        message: "Client secret values must be unique within a client"
      });
    }
    values.add(credential.secret);
  }
  const rotationNames = new Set<string>();
  for (const [index, name] of (client.rotationAllowedNames ?? []).entries()) {
    if (rotationNames.has(name)) {
      ctx.addIssue({
        code: "custom",
        path: ["rotationAllowedNames", index],
        message: `Duplicate allowed rotation name: ${name}`
      });
    }
    rotationNames.add(name);
  }
});

const tenantSchema = z.object({
  tenantId: z.string().regex(/^[A-Za-z0-9._-]+$/, "tenantId may only contain letters, numbers, '.', '_', and '-'"),
  displayName: z.string().min(1),
  clients: z.array(clientSchema).min(1),
  users: z.array(userSchema).default([]),
  sharedUsers: z.array(sharedUserSchema).default([]),
  devices: z.array(deviceSchema).default([]),
  secure: z.boolean().default(false),
  enableSessions: z.boolean().default(true),
  sessionLifetimeSeconds: z.number().int().positive().default(8 * 60 * 60),
  twoFactorEnabled: z.boolean().default(false),
  twoFactorMandatory: z.boolean().default(false),
  passkeysEnabled: z.boolean().default(false),
  passkeysMandatory: z.boolean().default(false),
});

const tlsSchema = z.object({
  keyPath: z.string().min(1).optional(),
  certPath: z.string().min(1).optional(),
  autoGenerate: z.boolean().default(false),
  hosts: z.array(z.string().min(1)).default(["localhost", "127.0.0.1"]),
  days: z.number().int().positive().default(365)
}).superRefine((tls, ctx) => {
  if (!tls.autoGenerate && (!tls.keyPath || !tls.certPath)) {
    ctx.addIssue({
      code: "custom",
      message: "tls.keyPath and tls.certPath are required unless tls.autoGenerate is true"
    });
  }
  if ((tls.keyPath && !tls.certPath) || (!tls.keyPath && tls.certPath)) {
    ctx.addIssue({
      code: "custom",
      message: "tls.keyPath and tls.certPath must be set together"
    });
  }
});

const loggingLevelSchema = z.enum(["error", "warn", "info", "http", "verbose", "debug", "silly"]);

const defaultRotatingFileLoggingConfig = {
  filename: "logs/az-oidc-mock-%DATE%.log",
  datePattern: "YYYY-MM-DD",
  maxSize: "20m",
  maxFiles: "14d",
  zippedArchive: false
};

const rotatingFileLoggingSchema = z.object({
  filename: z.string().min(1).default(defaultRotatingFileLoggingConfig.filename),
  datePattern: z.string().min(1).default(defaultRotatingFileLoggingConfig.datePattern),
  maxSize: z.string().min(1).default(defaultRotatingFileLoggingConfig.maxSize),
  maxFiles: z.string().min(1).default(defaultRotatingFileLoggingConfig.maxFiles),
  zippedArchive: z.boolean().default(defaultRotatingFileLoggingConfig.zippedArchive)
});

const httpLoggingOptionsSchema = z.object({
  host: z.string().min(1),
  path: z.string().startsWith("/").default("/logs"),
  username: z.string().min(1).optional(),
  password: z.string().min(1).optional(),
  bearer: z.string().min(1).optional(),
  headers: z.record(z.string(), z.string()).default({})
});

function validateHttpLoggingAuth(
  http: { username?: string; password?: string; bearer?: string },
  ctx: z.RefinementCtx
): void {
  const hasUsername = http.username !== undefined;
  const hasPassword = http.password !== undefined;
  if (hasUsername !== hasPassword) {
    ctx.addIssue({
      code: "custom",
      message: "logging.http.username and logging.http.password must be set together"
    });
  }
  if (hasUsername && http.bearer) {
    ctx.addIssue({
      code: "custom",
      message: "Use either logging.http basic authentication or bearer authentication"
    });
  }
}

const httpLoggingSchema = httpLoggingOptionsSchema.extend({
  port: z.number().int().positive().default(80),
  ssl: z.boolean().default(false)
}).superRefine(validateHttpLoggingAuth);

const httpsLoggingSchema = httpLoggingOptionsSchema.extend({
  port: z.number().int().positive().default(443),
  ssl: z.literal(true).default(true)
}).superRefine(validateHttpLoggingAuth);

const loggingTransportSchema = z.discriminatedUnion("transport", [
  z.object({ transport: z.literal("console") }).strict(),
  z.object({
    transport: z.literal("file"),
    file: rotatingFileLoggingSchema.default(defaultRotatingFileLoggingConfig)
  }).strict(),
  z.object({
    transport: z.literal("http"),
    http: httpLoggingSchema
  }).strict(),
  z.object({
    transport: z.literal("https"),
    http: httpsLoggingSchema
  }).strict()
]);

const singleLoggingSchema = z.discriminatedUnion("transport", [
  z.object({
    transport: z.literal("console"),
    level: loggingLevelSchema.default("debug")
  }).strict(),
  z.object({
    transport: z.literal("file"),
    level: loggingLevelSchema.default("debug"),
    file: rotatingFileLoggingSchema.default(defaultRotatingFileLoggingConfig)
  }).strict(),
  z.object({
    transport: z.literal("http"),
    level: loggingLevelSchema.default("debug"),
    http: httpLoggingSchema
  }).strict(),
  z.object({
    transport: z.literal("https"),
    level: loggingLevelSchema.default("debug"),
    http: httpsLoggingSchema
  }).strict()
]);

const multipleLoggingSchema = z.object({
  level: loggingLevelSchema.default("debug"),
  transports: z.array(loggingTransportSchema).min(1)
}).strict();

const loggingSchema = z.union([singleLoggingSchema, multipleLoggingSchema]);

const appConfigSchema = z.object({
  port: z.number().int().positive().default(3000),
  baseUrl: z.string().url(),
  tls: tlsSchema.optional(),
  verbose: z.boolean().default(false),
  logging: loggingSchema.optional(),
  tokenLifetimeSeconds: z.number().int().positive().default(3600),
  refreshTokenLifetimeSeconds: z.number().int().positive().default(86400),
  rotateRefreshTokens: z.boolean().default(true),
  tenants: z.array(tenantSchema).min(1)
});

export type MockUser = z.infer<typeof userSchema>;
export type MockDevice = z.infer<typeof deviceSchema>;
export type MockClient = z.infer<typeof clientSchema>;
export type MockTenant = z.infer<typeof tenantSchema>;
export type LoggingTransportConfig = z.infer<typeof loggingTransportSchema>;
export type LoggingConfig = z.infer<typeof loggingSchema>;
export type AppConfig = z.infer<typeof appConfigSchema>;

export type ConfigWatcher = {
  close: () => void;
};

/**
 * Validates raw config data and checks cross-record uniqueness constraints.
 */
export function parseConfig(raw: unknown): AppConfig {
  const parsed = appConfigSchema.parse(raw);
  validateConfigUniqueness(parsed);
  return parsed;
}

/**
 * Loads, validates, and normalizes the JSON configuration file.
 */
export function loadConfig(configPath = process.env.CONFIG_PATH ?? "config.json"): AppConfig {
  const resolved = path.resolve(configPath);
  ensurePrivateFilePermissions(resolved);
  const raw = fs.readFileSync(resolved, "utf8");
  const parsed = parseConfig(JSON.parse(raw));

  return {
    ...parsed,
    port: readPortOverride(parsed.port),
    baseUrl: readBaseUrlOverride(parsed.baseUrl),
    tls: readTlsOverride(parsed.tls),
    verbose: readBooleanOverride("OIDC_MOCK_VERBOSE", parsed.verbose)
  };
}

/**
 * Writes a validated configuration file atomically.
 */
export function saveConfig(configPath: string, nextConfig: AppConfig): AppConfig {
  const parsed = parseConfig(normalizeConfigForSave(nextConfig));
  const resolved = path.resolve(configPath);
  writePrivateFileAtomically(resolved, `${JSON.stringify(parsed, null, 2)}\n`);
  return parsed;
}

/**
 * Normalizes UI-edited config values before validation and persistence.
 */
function normalizeConfigForSave(config: AppConfig): AppConfig {
  return {
    ...config,
    tenants: config.tenants.map((tenant) => ({
      ...tenant,
      // Mandatory modes imply the corresponding optional setup capability.
      twoFactorEnabled: tenant.twoFactorEnabled || tenant.twoFactorMandatory,
      passkeysEnabled: tenant.passkeysEnabled || tenant.passkeysMandatory,
      sharedUsers: tenant.sharedUsers ?? [],
      clients: tenant.clients.map((client) => ({
        ...client,
        // The admin UI accepts comma, whitespace, or newline separated scope text.
        allowedScopes: client.allowedScopes.flatMap((scope) => scope.split(/[\s,]+/).map((item) => item.trim()).filter(Boolean))
      }))
    }))
  };
}

/**
 * Watches the configuration file and emits only successfully parsed configs.
 */
export function watchConfig(
  configPath: string,
  onReload: (config: AppConfig) => void,
  onError: (error: unknown) => void = console.error
): ConfigWatcher {
  const resolved = path.resolve(configPath);
  let lastMtimeMs = fs.statSync(resolved).mtimeMs;

  fs.watchFile(resolved, { interval: 500 }, (current, previous) => {
    // Ignore initialization and duplicate watch events from the same file timestamp.
    if (previous.mtimeMs === 0) {
      lastMtimeMs = current.mtimeMs;
      return;
    }
    if (current.mtimeMs === previous.mtimeMs || current.mtimeMs <= lastMtimeMs) {
      return;
    }
    lastMtimeMs = current.mtimeMs;

    try {
      // Only publish a reload after the new file parses and validates successfully.
      onReload(loadConfig(resolved));
    } catch (error) {
      onError(error);
    }
  });

  return {
    /**
     * Stops the polling watcher for this config file.
     */
    close: () => {
      fs.unwatchFile(resolved);
    }
  };
}

/**
 * Builds the Azure v2.0-style issuer value for a tenant.
 */
export function tenantIssuer(config: AppConfig, tenantId: string): string {
  return `${config.baseUrl.replace(/\/$/, "")}/${tenantId}/v2.0`;
}

/**
 * Reads and validates the optional numeric port override.
 */
function readPortOverride(fallback: number): number {
  if (!process.env.PORT) {
    return fallback;
  }
  const port = Number(process.env.PORT);
  if (!Number.isInteger(port) || port <= 0) {
    throw new Error(`Invalid PORT override: ${process.env.PORT}`);
  }
  return port;
}

/**
 * Reads and validates the optional base URL override.
 */
function readBaseUrlOverride(fallback: string): string {
  const override = process.env.OIDC_MOCK_BASE_URL ?? process.env.BASE_URL;
  if (!override) {
    return fallback;
  }

  try {
    new URL(override);
    return override;
  } catch {
    if (process.env.OIDC_MOCK_BASE_URL) {
      throw new Error(`Invalid OIDC_MOCK_BASE_URL override: ${process.env.OIDC_MOCK_BASE_URL}`);
    }
    return fallback;
  }
}

/**
 * Reads optional TLS certificate paths used by the startup listener.
 */
function readTlsOverride(fallback: AppConfig["tls"]): AppConfig["tls"] {
  const keyPath = process.env.OIDC_MOCK_TLS_KEY_PATH;
  const certPath = process.env.OIDC_MOCK_TLS_CERT_PATH;
  const autoGenerate = readOptionalBooleanOverride("OIDC_MOCK_TLS_AUTO_GENERATE");
  const hosts = process.env.OIDC_MOCK_TLS_HOSTS;
  if (!keyPath && !certPath && autoGenerate === undefined && !hosts) {
    return fallback;
  }
  if (!fallback && !keyPath && !certPath && autoGenerate === false && !hosts) {
    return undefined;
  }

  // Environment values layer on top of config-file TLS settings.
  const override = {
    ...(fallback ?? {}),
    ...(keyPath ? { keyPath } : {}),
    ...(certPath ? { certPath } : {}),
    ...(autoGenerate !== undefined ? { autoGenerate } : {}),
    ...(hosts ? { hosts: hosts.split(",").map((host) => host.trim()).filter(Boolean) } : {})
  };

  if (!keyPath || !certPath) {
    if (keyPath || certPath) {
      throw new Error("OIDC_MOCK_TLS_KEY_PATH and OIDC_MOCK_TLS_CERT_PATH must be set together");
    }
  }
  return tlsSchema.parse(override);
}

/**
 * Reads a boolean environment override using common truthy and falsy values.
 */
function readBooleanOverride(name: string, fallback: boolean): boolean {
  const value = process.env[name];
  if (!value) {
    return fallback;
  }

  if (["1", "true", "yes", "on"].includes(value.toLowerCase())) {
    return true;
  }
  if (["0", "false", "no", "off"].includes(value.toLowerCase())) {
    return false;
  }
  throw new Error(`Invalid ${name} override: ${value}`);
}

/**
 * Reads an optional boolean override and leaves it undefined when absent.
 */
function readOptionalBooleanOverride(name: string): boolean | undefined {
  const value = process.env[name];
  if (!value) {
    return undefined;
  }
  return readBooleanOverride(name, false);
}

/**
 * Validates uniqueness and cross-tenant references that schemas cannot express.
 */
function validateConfigUniqueness(config: AppConfig): void {
  const tenantIds = new Set<string>();
  for (const tenant of config.tenants) {
    // Tenant, client, and device identifiers are addressable by protocol routes.
    if (tenantIds.has(tenant.tenantId)) {
      throw new Error(`Duplicate tenantId in config: ${tenant.tenantId}`);
    }
    tenantIds.add(tenant.tenantId);

    const clientIds = new Set<string>();
    for (const client of tenant.clients) {
      if (clientIds.has(client.clientId)) {
        throw new Error(`Duplicate clientId "${client.clientId}" in tenant "${tenant.tenantId}"`);
      }
      clientIds.add(client.clientId);
    }

    const deviceIds = new Set<string>();
    for (const device of tenant.devices) {
      if (deviceIds.has(device.deviceId)) {
        throw new Error(`Duplicate deviceId "${device.deviceId}" in tenant "${tenant.tenantId}"`);
      }
      deviceIds.add(device.deviceId);
    }

    const userSubs = new Set<string>();
    const usernames = new Set<string>();
    for (const user of tenant.users) {
      if (userSubs.has(user.sub)) {
        throw new Error(`Duplicate user sub "${user.sub}" in tenant "${tenant.tenantId}"`);
      }
      userSubs.add(user.sub);
      const normalizedUsername = user.preferred_username.toLowerCase();
      if (usernames.has(normalizedUsername)) {
        throw new Error(`Duplicate preferred_username "${user.preferred_username}" in tenant "${tenant.tenantId}"`);
      }
      usernames.add(normalizedUsername);
    }
  }

  // Shared accounts must point at an existing source tenant and user.
  for (const tenant of config.tenants) {
    for (const sharedUser of tenant.sharedUsers ?? []) {
      const homeTenant = config.tenants.find((candidate) => candidate.tenantId === sharedUser.tenantId);
      if (!homeTenant) {
        throw new Error(`Shared user tenant "${sharedUser.tenantId}" referenced by tenant "${tenant.tenantId}" does not exist`);
      }
      if (!homeTenant.users.some((user) => user.sub === sharedUser.userSub)) {
        throw new Error(`Shared user "${sharedUser.userSub}" from tenant "${sharedUser.tenantId}" referenced by tenant "${tenant.tenantId}" does not exist`);
      }
    }
  }
}
