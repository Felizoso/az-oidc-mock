import type { MockTenant, MockUser } from "../config.js";

export type MfaLoginView =
  | {
    mode: "choose";
    challenge: string;
    params: Record<string, string>;
    mandatory: boolean;
    error?: string;
  }
  | {
    mode: "setup";
    challenge: string;
    params: Record<string, string>;
    secret: string;
    otpauthUri: string;
    qrCodeDataUrl: string;
    mandatory: boolean;
    error?: string;
  }
  | {
    mode: "verify";
    challenge: string;
    params: Record<string, string>;
    error?: string;
  };

export type PasskeyLoginView = {
  challenge: string;
  params: Record<string, string>;
  mandatory: boolean;
  error?: string;
};

/**
 * Renders the login page for an authorization request.
 */
export function renderLoginPage(
  tenant: MockTenant,
  params: Record<string, string>,
  error?: string,
  users = tenant.users,
  username?: string
): string {
  const hiddenFields = Object.entries(params)
    .map(([key, value]) => `<input type="hidden" name="${escapeHtml(key)}" value="${escapeHtml(value)}">`)
    .join("\n");
  const hasPasskeys = tenant.passkeysEnabled || tenant.passkeysMandatory;

  const formContent = tenant.secure ? `
      ${error ? `<div class="error" role="alert">${escapeHtml(error)}</div>` : ""}
      ${hasPasskeys ? `<div id="passkey-error" class="error" role="alert" hidden></div>` : ""}
      <label>
        <span>Email or username</span>
        <input name="username" type="text" inputmode="email" value="${escapeHtml(username ?? "")}" autocomplete="${hasPasskeys ? "username webauthn" : "username"}" required autofocus>
      </label>
      <label>
        <span>Password</span>
        <input name="password" type="password" autocomplete="current-password" required>
      </label>
      <button class="primary" type="submit">Sign in</button>
      ${hasPasskeys ? `<button class="secondary" type="button" id="passkey-login">Use passkey</button>` : ""}`
    : users.length > 0
      ? `
      ${error ? `<div class="error" role="alert">${escapeHtml(error)}</div>` : ""}
      ${users
        .map(
          (user) => `
        <button class="user" type="submit" name="user_sub" value="${escapeHtml(user.sub)}">
          <span>${escapeHtml(user.name)}</span>
          <small>${escapeHtml(user.preferred_username)}</small>
        </button>`
        )
        .join("\n")}`
      : `<div class="error" role="alert">No mock users are configured for this tenant.</div>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(tenant.displayName)} Login</title>
  <style>
    :root { color-scheme: light; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f6f8fb; color: #172033; }
    main { width: min(440px, calc(100vw - 32px)); background: #fff; border: 1px solid #d7dde8; border-radius: 8px; box-shadow: 0 14px 40px rgb(20 31 54 / 12%); }
    header { padding: 24px 24px 12px; border-bottom: 1px solid #e7ebf2; }
    h1 { margin: 0; font-size: 22px; font-weight: 650; }
    p { margin: 8px 0 0; color: #526070; }
    form { display: grid; gap: 10px; padding: 18px; }
    label { display: grid; gap: 6px; color: #334155; font-weight: 600; }
    input { width: 100%; box-sizing: border-box; border: 1px solid #cbd5e1; border-radius: 6px; padding: 11px 12px; font: inherit; }
    input:focus-visible, button:focus-visible, a:focus-visible { outline: 2px solid #1d4ed8; outline-offset: 2px; border-color: #1d4ed8; }
    button { appearance: none; border-radius: 6px; font: inherit; font-weight: 650; padding: 12px 14px; cursor: pointer; }
    button:disabled { opacity: 0.6; cursor: not-allowed; }
    .primary { border: 0; background: #1f66bd; color: #fff; }
    .primary:hover:not(:disabled) { background: #185199; }
    .secondary { border: 1px solid #cbd5e1; background: #fff; color: #172033; }
    .secondary:hover:not(:disabled) { border-color: #1f66bd; background: #f7fbff; }
    .error { border: 1px solid #f0b8b8; border-radius: 6px; background: #fff5f5; color: #9b1c1c; padding: 10px 12px; }
    .user { appearance: none; width: 100%; border: 1px solid #d9e0ea; border-radius: 8px; background: #fff; text-align: left; padding: 14px 16px; cursor: pointer; }
    .user:hover { border-color: #1f66bd; background: #f7fbff; }
    .user span { display: block; font-weight: 650; color: #142033; }
    .user small { display: block; margin-top: 3px; color: #617085; }
  </style>
</head>
<body>
  <main>
    <header>
      <h1>${escapeHtml(tenant.displayName)}</h1>
      <p>${tenant.secure ? "Sign in to continue." : "Select a mock user to continue."}</p>
    </header>
    <form method="post" action="/${encodeURIComponent(tenant.tenantId)}/login">
      ${hiddenFields}
      ${formContent}
    </form>
  </main>
  ${tenant.secure && hasPasskeys ? renderPasskeyLoginScript(tenant, params) : ""}
</body>
</html>`;
}

/**
 * Renders the passkey enrollment page shown after password/MFA login.
 */
export function renderPasskeyPage(tenant: MockTenant, view: PasskeyLoginView): string {
  const hiddenFields = Object.entries(view.params)
    .map(([key, value]) => `<input type="hidden" name="${escapeHtml(key)}" value="${escapeHtml(value)}">`)
    .join("\n");
  const error = view.error ? `<div class="error" role="alert">${escapeHtml(view.error)}</div>` : "";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(tenant.displayName)} Passkey</title>
  <style>
    :root { color-scheme: light; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f6f8fb; color: #172033; }
    main { width: min(480px, calc(100vw - 32px)); background: #fff; border: 1px solid #d7dde8; border-radius: 8px; box-shadow: 0 14px 40px rgb(20 31 54 / 12%); }
    header { padding: 24px 24px 12px; border-bottom: 1px solid #e7ebf2; }
    h1 { margin: 0; font-size: 22px; font-weight: 650; }
    p { margin: 8px 0 0; color: #526070; line-height: 1.5; }
    form, .body { display: grid; gap: 12px; padding: 18px; }
    button { appearance: none; border-radius: 6px; font: inherit; font-weight: 650; padding: 12px 14px; cursor: pointer; }
    button:disabled { opacity: 0.6; cursor: not-allowed; }
    button:focus-visible, a:focus-visible { outline: 2px solid #1d4ed8; outline-offset: 2px; }
    .primary { border: 0; background: #1f66bd; color: #fff; }
    .primary:hover:not(:disabled) { background: #185199; }
    .secondary { border: 1px solid #cbd5e1; background: #fff; color: #172033; }
    .secondary:hover:not(:disabled) { border-color: #1f66bd; background: #f7fbff; }
    .error { border: 1px solid #f0b8b8; border-radius: 6px; background: #fff5f5; color: #9b1c1c; padding: 10px 12px; }
    .hint { color: #526070; font-size: 14px; line-height: 1.5; }
  </style>
</head>
<body>
  <main>
    <header>
      <h1>${escapeHtml(tenant.displayName)}</h1>
      <p>${view.mandatory ? "Set up a passkey to continue." : "You can add a passkey for faster sign-in next time."}</p>
    </header>
    <div class="body">
      ${error}
      <div id="passkey-error" class="error" role="alert" hidden></div>
      <p class="hint">Your browser or device will ask you to create a passkey for this account.</p>
      <button class="primary" type="button" id="setup-passkey">Set Up Passkey</button>
      ${view.mandatory ? "" : `<form method="post" action="/${encodeURIComponent(tenant.tenantId)}/login">${hiddenFields}<input type="hidden" name="passkey_challenge" value="${escapeHtml(view.challenge)}"><button class="secondary" type="submit" name="passkey_action" value="continue">Continue without passkey</button></form>`}
    </div>
  </main>
  <script>
    const challenge = ${serializeJsonForScript(view.challenge)};
    // WebAuthn uses ArrayBuffer values, while the server transports them as base64url strings.
    const decode = (value) => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=')), (char) => char.charCodeAt(0));
    const encode = (value) => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
    const setupButton = document.getElementById('setup-passkey');
    const errorBanner = document.getElementById('passkey-error');
    const showError = (message) => {
      if (!errorBanner) return;
      errorBanner.textContent = message;
      errorBanner.hidden = !message;
    };
    setupButton.addEventListener('click', async () => {
      showError('');
      setupButton.disabled = true;
      try {
        // Fetch signed registration options, invoke the browser authenticator, then save it.
        const optionsResponse = await fetch('/${encodeURIComponent(tenant.tenantId)}/passkeys/register/options', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ passkey_challenge: challenge })
        });
        const options = await optionsResponse.json();
        if (!optionsResponse.ok) throw new Error(options.error_description || 'Unable to start passkey setup');
        options.publicKey.challenge = decode(options.publicKey.challenge);
        options.publicKey.user.id = decode(options.publicKey.user.id);
        options.publicKey.excludeCredentials = (options.publicKey.excludeCredentials || []).map((item) => ({ ...item, id: decode(item.id) }));
        const credential = await navigator.credentials.create({ publicKey: options.publicKey });
        const verifyResponse = await fetch('/${encodeURIComponent(tenant.tenantId)}/passkeys/register', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            registration_token: options.registrationToken,
            id: credential.id,
            rawId: encode(credential.rawId),
            response: {
              clientDataJSON: encode(credential.response.clientDataJSON),
              attestationObject: encode(credential.response.attestationObject)
            }
          })
        });
        const result = await verifyResponse.json();
        if (!verifyResponse.ok) throw new Error(result.error_description || 'Unable to save passkey');
        location.assign(result.redirect);
      } catch (error) {
        showError(error && error.message ? error.message : String(error));
      } finally {
        setupButton.disabled = false;
      }
    });
  </script>
</body>
</html>`;
}

/**
 * Renders the TOTP MFA page for setup, verification, or optional enrollment.
 */
export function renderMfaPage(tenant: MockTenant, view: MfaLoginView): string {
  const hiddenFields = Object.entries(view.params)
    .map(([key, value]) => `<input type="hidden" name="${escapeHtml(key)}" value="${escapeHtml(value)}">`)
    .join("\n");
  const error = view.error ? `<div class="error" role="alert">${escapeHtml(view.error)}</div>` : "";
  const body = renderMfaBody(view, error);

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(tenant.displayName)} Two-factor Login</title>
  <style>
    :root { color-scheme: light; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f6f8fb; color: #172033; }
    main { width: min(480px, calc(100vw - 32px)); background: #fff; border: 1px solid #d7dde8; border-radius: 8px; box-shadow: 0 14px 40px rgb(20 31 54 / 12%); }
    header { padding: 24px 24px 12px; border-bottom: 1px solid #e7ebf2; }
    h1 { margin: 0; font-size: 22px; font-weight: 650; }
    p { margin: 8px 0 0; color: #526070; line-height: 1.5; }
    form { display: grid; gap: 12px; padding: 18px; }
    label { display: grid; gap: 6px; color: #334155; font-weight: 600; }
    input { width: 100%; box-sizing: border-box; border: 1px solid #cbd5e1; border-radius: 6px; padding: 11px 12px; font: inherit; }
    input:focus-visible, button:focus-visible, a:focus-visible { outline: 2px solid #1d4ed8; outline-offset: 2px; border-color: #1d4ed8; }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; }
    button { appearance: none; border-radius: 6px; font: inherit; font-weight: 650; padding: 12px 14px; cursor: pointer; }
    .primary { border: 0; background: #1f66bd; color: #fff; }
    .primary:hover { background: #185199; }
    .secondary { border: 1px solid #cbd5e1; background: #fff; color: #172033; }
    .secondary:hover { border-color: #1f66bd; background: #f7fbff; }
    .error { border: 1px solid #f0b8b8; border-radius: 6px; background: #fff5f5; color: #9b1c1c; padding: 10px 12px; }
    .secret { border: 1px solid #d7dde8; border-radius: 6px; background: #f8fafc; padding: 12px; overflow-wrap: anywhere; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: #172033; }
    .qr-code-container { display: grid; place-items: center; border: 1px solid #d7dde8; border-radius: 6px; background: #fff; padding: 12px; }
    .qr-code { display: block; width: 220px; max-width: 100%; height: auto; image-rendering: pixelated; }
    .hint { color: #526070; font-size: 14px; line-height: 1.5; }
    a { color: #1f66bd; }
  </style>
</head>
<body>
  <main>
    <header>
      <h1>${escapeHtml(tenant.displayName)}</h1>
      <p>${view.mode === "verify" ? "Enter your authenticator code to continue." : "Set up two-factor authentication for this tenant."}</p>
    </header>
    <form method="post" action="/${encodeURIComponent(tenant.tenantId)}/login">
      ${hiddenFields}
      <input type="hidden" name="mfa_challenge" value="${escapeHtml(view.challenge)}">
      ${body}
    </form>
  </main>
</body>
</html>`;
}

/**
 * Renders the specific MFA form controls for the current MFA mode.
 */
function renderMfaBody(view: MfaLoginView, error: string): string {
  if (view.mode === "choose") {
    return `
      ${error}
      <p class="hint">Two-factor authentication is available for this tenant. You can set it up now or continue without it.</p>
      <div class="actions">
        <button class="primary" type="submit" name="mfa_action" value="setup">Set up 2FA</button>
        <button class="secondary" type="submit" name="mfa_action" value="continue">Continue without 2FA</button>
      </div>`;
  }

  if (view.mode === "setup") {
    return `
      ${error}
      <p class="hint">${view.mandatory ? "Two-factor authentication is required before this login can continue." : "Add this account to your authenticator app, then enter the 6-digit code."}</p>
      <div class="qr-code-container"><img class="qr-code" src="${escapeHtml(view.qrCodeDataUrl)}" alt="QR code for authenticator setup"></div>
      <p class="hint">Scan this QR code with your authenticator app. If you cannot scan it, enter this setup key manually:</p>
      <div class="secret">${escapeHtml(view.secret)}</div>
      <p class="hint"><a href="${escapeHtml(view.otpauthUri)}">Open authenticator setup link</a></p>
      <label>
        <span>Authenticator Code</span>
        <input name="mfa_code" inputmode="numeric" pattern="[0-9 ]{6,}" autocomplete="one-time-code" required autofocus>
      </label>
      <div class="actions">
        <button class="primary" type="submit" name="mfa_action" value="setup">Verify and continue</button>
        ${view.mandatory ? "" : `<button class="secondary" type="submit" name="mfa_action" value="continue" formnovalidate>Continue without 2FA</button>`}
      </div>`;
  }

  return `
      ${error}
      <label>
        <span>Authenticator Code</span>
        <input name="mfa_code" inputmode="numeric" pattern="[0-9 ]{6,}" autocomplete="one-time-code" required autofocus>
      </label>
      <button class="primary" type="submit" name="mfa_action" value="verify">Verify</button>`;
}

/**
 * Renders browser-side passkey login code for the secure login page.
 */
function renderPasskeyLoginScript(tenant: MockTenant, params: Record<string, string>): string {
  return `<script>
    const passkeyParams = ${serializeJsonForScript(params)};
    // WebAuthn uses ArrayBuffer values, while the server transports them as base64url strings.
    const decode = (value) => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=')), (char) => char.charCodeAt(0));
    const encode = (value) => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
    const passkeyButton = document.getElementById('passkey-login');
    const errorBanner = document.getElementById('passkey-error');
    const showError = (message) => {
      if (!errorBanner) return;
      errorBanner.textContent = message;
      errorBanner.hidden = !message;
    };
    passkeyButton?.addEventListener('click', async () => {
      const usernameInput = document.querySelector('input[name="username"]');
      const username = usernameInput ? usernameInput.value.trim() : '';
      if (!username) {
        showError('Enter your email or username to use a passkey.');
        usernameInput?.focus();
        return;
      }
      showError('');
      passkeyButton.disabled = true;
      try {
        // Fetch allowed credentials, ask the browser to sign in, then complete authorization.
        const optionsResponse = await fetch('/${encodeURIComponent(tenant.tenantId)}/passkeys/authenticate/options', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ ...passkeyParams, username })
        });
        const options = await optionsResponse.json();
        if (!optionsResponse.ok) throw new Error(options.error_description || 'Unable to start passkey login');
        options.publicKey.challenge = decode(options.publicKey.challenge);
        options.publicKey.allowCredentials = (options.publicKey.allowCredentials || []).map((item) => ({ ...item, id: decode(item.id) }));
        const credential = await navigator.credentials.get({ publicKey: options.publicKey });
        const verifyResponse = await fetch('/${encodeURIComponent(tenant.tenantId)}/passkeys/authenticate', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            authentication_token: options.authenticationToken,
            id: credential.id,
            rawId: encode(credential.rawId),
            response: {
              clientDataJSON: encode(credential.response.clientDataJSON),
              authenticatorData: encode(credential.response.authenticatorData),
              signature: encode(credential.response.signature)
            }
          })
        });
        const result = await verifyResponse.json();
        if (!verifyResponse.ok) throw new Error(result.error_description || 'Unable to verify passkey');
        location.assign(result.redirect);
      } catch (error) {
        showError(error && error.message ? error.message : String(error));
      } finally {
        passkeyButton.disabled = false;
      }
    });
  </script>`;
}

/**
 * Serializes JSON safely for embedding inside an inline HTML <script> tag.
 */
function serializeJsonForScript(value: unknown): string {
  return JSON.stringify(value)
    .replaceAll("<", "\\u003c")
    .replaceAll(">", "\\u003e")
    .replaceAll("&", "\\u0026")
    .replaceAll("\u2028", "\\u2028")
    .replaceAll("\u2029", "\\u2029");
}

/**
 * Escapes dynamic text before placing it into the login page HTML.
 */
function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}
