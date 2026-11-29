import type { MockUser } from "../config.js";

/**
 * Renders the authenticated admin single-page UI.
 */
export function renderAdminPage(user: MockUser): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>OIDC Admin</title>
  <script>
    try {
      const theme = localStorage.getItem("az_oidc_admin_theme") || "system";
      if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;
    } catch {}
  </script>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #eaf4ff;
      --bg-start: #f8fbff;
      --bg-end: #dbeafe;
      --glow-a: rgba(59, 130, 246, .18);
      --glow-b: rgba(14, 165, 233, .15);
      --surface: rgba(255, 255, 255, .58);
      --surface-2: rgba(255, 255, 255, .72);
      --sidebar: rgba(255, 255, 255, .46);
      --field: rgba(255, 255, 255, .78);
      --button-bg: rgba(255, 255, 255, .52);
      --button-hover: rgba(255, 255, 255, .74);
      --glass-line: rgba(255, 255, 255, .58);
      --side-line: rgba(255, 255, 255, .42);
      --line: rgba(76, 129, 190, .24);
      --line-strong: rgba(49, 102, 175, .38);
      --text: #14345f;
      --muted: #527094;
      --primary: #2563eb;
      --primary-soft: rgba(37, 99, 235, .10);
      --danger: #dc2626;
      --focus: #1d4ed8;
      --shadow: 0 18px 52px rgba(37, 99, 235, .13);
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-weight: 360;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0c1b33;
        --bg-start: #10233f;
        --bg-end: #071426;
        --glow-a: rgba(59, 130, 246, .22);
        --glow-b: rgba(125, 211, 252, .13);
        --surface: rgba(15, 32, 59, .58);
        --surface-2: rgba(25, 52, 88, .66);
        --sidebar: rgba(8, 20, 40, .48);
        --field: rgba(11, 25, 48, .70);
        --button-bg: rgba(255, 255, 255, .08);
        --button-hover: rgba(255, 255, 255, .13);
        --glass-line: rgba(191, 219, 254, .16);
        --side-line: rgba(191, 219, 254, .16);
        --line: rgba(147, 197, 253, .18);
        --line-strong: rgba(147, 197, 253, .34);
        --text: #e6f0ff;
        --muted: #9db7d6;
        --primary: #60a5fa;
        --primary-soft: rgba(96, 165, 250, .16);
        --danger: #f87171;
        --focus: #93c5fd;
        --shadow: 0 18px 52px rgba(2, 10, 24, .34);
      }
    }
    :root[data-theme="light"] {
      color-scheme: light;
      --bg: #eaf4ff;
      --bg-start: #f8fbff;
      --bg-end: #dbeafe;
      --glow-a: rgba(59, 130, 246, .18);
      --glow-b: rgba(14, 165, 233, .15);
      --surface: rgba(255, 255, 255, .58);
      --surface-2: rgba(255, 255, 255, .72);
      --sidebar: rgba(255, 255, 255, .46);
      --field: rgba(255, 255, 255, .78);
      --button-bg: rgba(255, 255, 255, .52);
      --button-hover: rgba(255, 255, 255, .74);
      --glass-line: rgba(255, 255, 255, .58);
      --side-line: rgba(255, 255, 255, .42);
      --line: rgba(76, 129, 190, .24);
      --line-strong: rgba(49, 102, 175, .38);
      --text: #14345f;
      --muted: #527094;
      --primary: #2563eb;
      --primary-soft: rgba(37, 99, 235, .10);
      --danger: #dc2626;
      --focus: #1d4ed8;
      --shadow: 0 18px 52px rgba(37, 99, 235, .13);
    }
    :root[data-theme="dark"] {
      color-scheme: dark;
      --bg: #0c1b33;
      --bg-start: #10233f;
      --bg-end: #071426;
      --glow-a: rgba(59, 130, 246, .22);
      --glow-b: rgba(125, 211, 252, .13);
      --surface: rgba(15, 32, 59, .58);
      --surface-2: rgba(25, 52, 88, .66);
      --sidebar: rgba(8, 20, 40, .48);
      --field: rgba(11, 25, 48, .70);
      --button-bg: rgba(255, 255, 255, .08);
      --button-hover: rgba(255, 255, 255, .13);
      --glass-line: rgba(191, 219, 254, .16);
      --side-line: rgba(191, 219, 254, .16);
      --line: rgba(147, 197, 253, .18);
      --line-strong: rgba(147, 197, 253, .34);
      --text: #e6f0ff;
      --muted: #9db7d6;
      --primary: #60a5fa;
      --primary-soft: rgba(96, 165, 250, .16);
      --danger: #f87171;
      --focus: #93c5fd;
      --shadow: 0 18px 52px rgba(2, 10, 24, .34);
    }
    * { box-sizing: border-box; }
    [v-cloak] { display: none; }
    body {
      margin: 0;
      min-height: 100dvh;
      background:
        radial-gradient(circle at 12% 8%, var(--glow-a), transparent 30%),
        radial-gradient(circle at 86% 18%, var(--glow-b), transparent 28%),
        linear-gradient(135deg, var(--bg-start) 0%, var(--bg) 45%, var(--bg-end) 100%);
      color: var(--text);
      font-weight: 360;
    }
    button, input, textarea, select { font: inherit; }
    button {
      min-height: 32px;
      border: 1px solid var(--line);
      border-radius: 5px;
      background: var(--button-bg);
      color: var(--text);
      padding: 5px 9px;
      cursor: pointer;
      font-size: 12px;
      font-weight: 380;
      box-shadow: 0 1px 0 rgba(255, 255, 255, .55) inset;
      transition: border-color .16s ease, background .16s ease, box-shadow .16s ease;
    }
    button:hover { border-color: var(--line-strong); background: var(--button-hover); }
    button:focus-visible, input:focus-visible, textarea:focus-visible, select:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
    button.primary { background: linear-gradient(180deg, #3b82f6, #2563eb); border-color: rgba(37, 99, 235, .52); color: #fff; font-weight: 480; }
    button.danger { border-color: color-mix(in srgb, var(--danger), transparent 64%); color: var(--danger); }
    button[disabled] { opacity: .55; cursor: not-allowed; }
    input, textarea, select { width: 100%; min-height: 32px; border: 1px solid var(--line); border-radius: 5px; background: var(--field); color: var(--text); padding: 5px 8px; font-size: 12px; font-weight: 360; box-shadow: 0 1px 0 rgba(255, 255, 255, .40) inset; }
    textarea { min-height: 68px; resize: vertical; font-family: "Fira Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; line-height: 1.36; }
    label { display: grid; gap: 4px; color: var(--muted); font-size: 11px; font-weight: 430; }
    .shell { min-height: 100dvh; display: grid; grid-template-columns: minmax(240px, 300px) 1fr; }
    aside {
      border-right: 1px solid var(--side-line);
      background: var(--sidebar);
      backdrop-filter: blur(18px);
      -webkit-backdrop-filter: blur(18px);
      padding: 18px;
      display: grid;
      align-content: start;
      gap: 14px;
      box-shadow: 12px 0 44px rgba(37, 99, 235, .08);
    }
    main { min-width: 0; padding: 18px; display: grid; gap: 16px; align-content: start; }
    .brand { display: grid; gap: 4px; }
    .brand h1 { margin: 0; font-size: 18px; line-height: 1.2; font-weight: 480; letter-spacing: 0; }
    .brand p, .meta { margin: 0; color: var(--muted); font-size: 11px; line-height: 1.42; }
    .theme-control { display: grid; gap: 6px; }
    .theme-control span { color: var(--muted); font-size: 11px; font-weight: 430; }
    .segmented { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 4px; }
    .segmented button { min-height: 28px; padding: 4px 6px; }
    .segmented button[aria-pressed="true"] { border-color: var(--line-strong); background: var(--primary-soft); color: var(--text); }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      border: 1px solid var(--glass-line);
      border-radius: 8px;
      background: var(--surface);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      padding: 12px;
      box-shadow: var(--shadow);
    }
    .toolbar strong { font-weight: 480; }
    .actions { display: flex; flex-wrap: wrap; gap: 6px; }
    .tenant-list { display: grid; gap: 6px; }
    .tenant-tab { width: 100%; min-height: 0; display: grid; gap: 3px; text-align: left; padding: 8px; }
    .tenant-tab[aria-current="true"] { border-color: rgba(37, 99, 235, .42); background: var(--primary-soft); box-shadow: 0 8px 24px rgba(37, 99, 235, .10); }
    .tenant-tab span { font-weight: 460; }
    .tenant-tab small { color: var(--muted); overflow-wrap: anywhere; }
    .panel {
      border: 1px solid var(--glass-line);
      border-radius: 8px;
      background: var(--surface);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      box-shadow: var(--shadow);
    }
    .panel-header { padding: 9px 11px; border-bottom: 1px solid var(--line); display: flex; align-items: center; justify-content: space-between; gap: 10px; }
    .panel-header h2 { margin: 0; font-size: 14px; font-weight: 480; }
    .panel-body { padding: 11px; display: grid; gap: 10px; }
    .grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
    .triple { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }
    .split { display: grid; grid-template-columns: minmax(220px, 300px) 1fr; gap: 10px; }
    .secret-row { display: grid; grid-template-columns: 1fr auto auto; gap: 6px; align-items: end; }
    .row-list { display: grid; gap: 6px; align-content: start; }
    .row-button { min-height: 0; display: grid; gap: 3px; text-align: left; padding: 8px; }
    .row-button strong { font-weight: 440; }
    .row-button[aria-current="true"] { border-color: rgba(37, 99, 235, .42); background: var(--primary-soft); }
    .row-button small { color: var(--muted); overflow-wrap: anywhere; }
    .badges { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 2px; }
    .badge { display: inline-flex; align-items: center; min-height: 18px; border: 1px solid var(--line); border-radius: 999px; padding: 1px 6px; color: var(--muted); background: var(--button-bg); font-size: 10px; line-height: 1.4; font-weight: 430; }
    .badge.on { border-color: rgba(37, 99, 235, .38); color: var(--text); background: var(--primary-soft); }
    .checks { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    .check { display: inline-flex; gap: 7px; align-items: center; color: var(--text); font-size: 12px; font-weight: 360; }
    .check input { width: 16px; min-height: 16px; }
    .share-box { display: grid; gap: 8px; border: 1px solid var(--line); border-radius: 8px; background: var(--surface-2); padding: 9px; }
    .share-box strong { font-size: 12px; font-weight: 480; }
    .named-secrets { display: grid; gap: 7px; }
    .secret-item { display: flex; align-items: center; justify-content: space-between; gap: 10px; border: 1px solid var(--line); border-radius: 6px; background: var(--surface-2); padding: 7px 8px; }
    .secret-item > div { display: grid; gap: 2px; min-width: 0; }
    .secret-item strong { font-size: 12px; font-weight: 460; overflow-wrap: anywhere; }
    .secret-item small { color: var(--muted); font-size: 10px; }
    .secret-source { color: var(--muted); font-size: 10px; white-space: nowrap; }
    dialog { width: min(460px, calc(100vw - 32px)); max-width: none; padding: 0; border: 1px solid var(--line-strong); border-radius: 10px; color: var(--text); background: var(--surface-2); box-shadow: 0 24px 80px rgba(2, 10, 24, .38); }
    dialog::backdrop { background: rgba(5, 17, 35, .58); backdrop-filter: blur(3px); }
    .secret-dialog-content { display: grid; gap: 14px; padding: 20px; }
    .secret-dialog-content h2 { margin: 0; font-size: 17px; font-weight: 500; }
    .secret-dialog-content p { margin: 0; color: var(--muted); font-size: 12px; line-height: 1.5; }
    .secret-dialog-content .actions { justify-content: flex-end; }
    .secret-dialog-content .secret-row { grid-template-columns: minmax(0, 1fr) auto; }
    .secret-value { font-family: "Fira Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    .status { border-radius: 5px; padding: 7px 8px; font-size: 11px; border: 1px solid var(--line); color: var(--muted); background: var(--surface-2); }
    .status.ok { border-color: rgba(22, 101, 52, .26); color: #166534; background: rgba(220, 252, 231, .68); }
    :root[data-theme="dark"] .status.ok { color: #bbf7d0; background: rgba(20, 83, 45, .42); }
    .status.error { border-color: rgba(190, 18, 60, .28); color: #9f1239; background: rgba(255, 228, 230, .72); }
    :root[data-theme="dark"] .status.error { color: #fecdd3; background: rgba(76, 5, 25, .44); }
    .empty { color: var(--muted); border: 1px dashed var(--line-strong); border-radius: 8px; padding: 13px; background: var(--surface); }
    .mono { font-family: "Fira Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    @media (max-width: 900px) {
      .shell { grid-template-columns: 1fr; }
      aside { border-right: 0; border-bottom: 1px solid var(--line); }
      .split, .grid, .triple { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <div id="app" class="shell"></div>

  <script>
    // Creates a new tenant object with the same defaults as the server schema.
    const blankTenant = () => ({
      tenantId: 'tenant-' + Math.random().toString(36).slice(2, 7),
      displayName: 'New Tenant',
      clients: [],
      users: [],
      devices: [],
      sharedUsers: [],
      secure: false,
      enableSessions: true,
      sessionLifetimeSeconds: 28800,
      twoFactorEnabled: false,
      twoFactorMandatory: false,
      passkeysEnabled: false,
      passkeysMandatory: false
    });
    // Converts multiline or comma-separated admin text fields into string arrays.
    const splitLines = (value) => String(value || '').split(/\\r?\\n|,/).map((item) => item.trim()).filter(Boolean);
    // Converts scope text into token-like values split on whitespace or commas.
    const splitTokens = (value) => String(value || '').split(/[\\s,]+/).map((item) => item.trim()).filter(Boolean);
    // Produces a mutable copy without preserving references to the loaded config.
    const clone = (value) => JSON.parse(JSON.stringify(value));
    // Generates URL-safe random values for client secrets and suggested passwords.
    const randomBase64Url = (bytes) => {
      const data = new Uint8Array(bytes);
      crypto.getRandomValues(data);
      return btoa(String.fromCharCode(...data)).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
    };
    // Escapes text before rendering dynamic config values into HTML.
    const escapeText = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;'
    })[char]);
    // Adds UI-only text fields and normalized booleans to the loaded config.
    const decorate = (config) => {
      const copy = clone(config);
      for (const tenant of copy.tenants) {
        tenant.devicesText = JSON.stringify(tenant.devices || [], null, 2);
        tenant.sharedUsers = tenant.sharedUsers || [];
        tenant.twoFactorEnabled = Boolean(tenant.twoFactorEnabled || tenant.twoFactorMandatory);
        tenant.twoFactorMandatory = Boolean(tenant.twoFactorMandatory);
        tenant.passkeysEnabled = Boolean(tenant.passkeysEnabled || tenant.passkeysMandatory);
        tenant.passkeysMandatory = Boolean(tenant.passkeysMandatory);
        for (const client of tenant.clients) {
          client.redirectUrisText = (client.redirectUris || []).join('\\n');
          client.allowedScopesText = (client.allowedScopes || []).join(' ');
          client.rotationAllowedNames = client.rotationAllowedNames || [];
          client.rotationAllowedNamesText = client.rotationAllowedNames.join('\\n');
          client.clientSecretLifetimeDaysText = client.clientSecretLifetimeDays == null ? '' : String(client.clientSecretLifetimeDays);
          client.rotationSecretMetadata = client.rotationSecretMetadata || [];
        }
        for (const user of tenant.users) {
          user.rolesText = (user.roles || []).join('\\n');
          user.claimsText = JSON.stringify(user.claims || {}, null, 2);
          user.newPassword = '';
        }
      }
      return copy;
    };
    // Removes UI-only fields and converts text inputs back into persisted config shape.
    const clean = (config) => {
      const copy = clone(config);
      for (const tenant of copy.tenants) {
        try {
          tenant.devices = JSON.parse(tenant.devicesText || '[]');
        } catch {
          throw new Error(\`Invalid Devices JSON in tenant "\${tenant.tenantId}"\`);
        }
        tenant.sharedUsers = tenant.sharedUsers || [];
        tenant.twoFactorEnabled = Boolean(tenant.twoFactorEnabled || tenant.twoFactorMandatory);
        tenant.twoFactorMandatory = Boolean(tenant.twoFactorMandatory);
        tenant.passkeysEnabled = Boolean(tenant.passkeysEnabled || tenant.passkeysMandatory);
        tenant.passkeysMandatory = Boolean(tenant.passkeysMandatory);
        delete tenant.devicesText;
        for (const client of tenant.clients) {
          client.redirectUris = splitLines(client.redirectUrisText);
          client.allowedScopes = splitTokens(client.allowedScopesText);
          client.rotationAllowedNames = splitTokens(client.rotationAllowedNamesText).map((name) => name.toLowerCase());
          if (!client.rotationAllowedNames.length) delete client.rotationAllowedNames;
          if (String(client.clientSecretLifetimeDaysText || '').trim() === '') delete client.clientSecretLifetimeDays;
          else client.clientSecretLifetimeDays = Number(client.clientSecretLifetimeDaysText);
          client.clientSecrets = client.clientSecrets || [];
          delete client.clientSecretLifetimeDaysText;
          delete client.rotationSecretMetadata;
          if (!client.clientSecret) delete client.clientSecret;
          delete client.redirectUrisText;
          delete client.allowedScopesText;
          delete client.rotationAllowedNamesText;
          delete client.clientSecretsText;
        }
        for (const user of tenant.users) {
          user.roles = splitLines(user.rolesText);
          try {
            user.claims = JSON.parse(user.claimsText || '{}');
          } catch {
            throw new Error(\`Invalid Claims JSON for user "\${user.sub}" in tenant "\${tenant.tenantId}"\`);
          }
          delete user.rolesText;
          delete user.claimsText;
          delete user.newPassword;
          delete user.showPassword;
        }
      }
      return copy;
    };

    // Holds all mutable browser-side UI state for the admin app.
    const state = {
      loading: true,
      saving: false,
      editable: { tenants: [] },
      selectedTenantId: '',
      selectedClientIndex: 0,
      selectedUserIndex: 0,
      selectedShareUserKey: '',
      namedSecretDialog: null,
      csrfToken: '',
      authStatus: {},
      themeMode: localStorage.getItem('az_oidc_admin_theme') || 'system',
      status: { type: '', message: '' }
    };
    // Selection helpers keep render/update handlers compact.
    const selectedTenant = () => state.editable.tenants.find((tenant) => tenant.tenantId === state.selectedTenantId) || state.editable.tenants[0];
    const selectedClient = () => selectedTenant()?.clients[state.selectedClientIndex];
    const restoreClientSelection = (tenantId, clientId) => {
      const tenant = state.editable.tenants.find((item) => item.tenantId === tenantId);
      if (!tenant) return;
      state.selectedTenantId = tenantId;
      state.selectedClientIndex = Math.max(0, tenant.clients.findIndex((item) => item.clientId === clientId));
    };
    const selectedUser = () => selectedTenant()?.users[state.selectedUserIndex];
    const shareTargets = () => selectedTenant() && selectedUser() ? state.editable.tenants.filter((tenant) => tenant !== selectedTenant()) : [];
    const shareUserOptions = () => selectedTenant()
      ? state.editable.tenants.filter((tenant) => tenant !== selectedTenant()).flatMap((tenant) => tenant.users.map((user) => ({
        key: tenant.tenantId + ':' + user.sub,
        tenantId: tenant.tenantId,
        userSub: user.sub,
        label: (user.name || user.preferred_username || user.sub) + ' - ' + (tenant.displayName || tenant.tenantId)
      })))
      : [];
    // Reads the latest runtime 2FA/passkey status for a tenant user.
    const userAuthStatus = (tenant, user) => state.authStatus?.[tenant?.tenantId]?.[user?.sub] || { mfa: false, passkey: false };
    // Uses version metadata only; the full secret is never returned by the admin API.
    const secretVersion = (client, name) => {
      const credential = (client.rotationSecretMetadata || []).find((item) => item.name.toLowerCase() === String(name).toLowerCase());
      if (!credential?.versions?.length) return undefined;
      return credential.versions.find((version) => version.state === 'current') ||
        credential.versions.find((version) => version.state === 'pending') ||
        [...credential.versions].sort((left, right) => Date.parse(right.created_at) - Date.parse(left.created_at))[0];
    };
    const secretSummary = (client, name) => {
      const version = secretVersion(client, name);
      if (!version) return 'Value hidden · No expiry configured';
      const hint = version.secret_hint || 'Value hidden';
      if (version.state === 'revoked') return hint + ' · Revoked';
      if (version.state === 'expired' && !version.expires_at) return hint + ' · Expired';
      if (!version.expires_at) return hint + ' · No expiry configured';
      const expires = new Intl.DateTimeFormat(undefined, { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }).format(new Date(version.expires_at));
      return hint + (version.state === 'expired' ? ' · Expired ' : ' · Expires ') + expires;
    };
    const apiManagedSecrets = (client) => (client.rotationSecretMetadata || []).filter((credential) => credential.source === 'api');
    const configuredNamedSecrets = (client) => (client.clientSecrets || []).filter((credential) =>
      !(client.rotationSecretMetadata || []).some((metadata) => metadata.source === 'api' && metadata.name.toLowerCase() === credential.name.toLowerCase())
    );
    // Renders compact text badges so security state is visible without relying on color alone.
    const renderAuthBadges = (tenant, user) => {
      const status = userAuthStatus(tenant, user);
      return \`<span class="badges" aria-label="Security enrollment"><span class="badge \${status.mfa ? 'on' : ''}">\${status.mfa ? '2FA set' : 'No 2FA'}</span><span class="badge \${status.passkey ? 'on' : ''}">\${status.passkey ? 'Passkey set' : 'No passkey'}</span></span>\`;
    };
    // Re-renders the full admin app and rebinds handlers because the DOM is replaced.
    const render = () => {
      const tenant = selectedTenant();
      const client = selectedClient();
      const user = selectedUser();
      const totalClients = state.editable.tenants.reduce((sum, item) => sum + item.clients.length, 0);
      const totalUsers = state.editable.tenants.reduce((sum, item) => sum + item.users.length, 0);
      const appRoot = document.getElementById('app');
      appRoot.removeAttribute('v-cloak');
      appRoot.innerHTML = \`
        <aside>
          <div class="brand"><h1>OIDC Admin</h1><p>Signed in as ${escapeHtml(user.preferred_username)}</p></div>
          <div class="theme-control" role="group" aria-label="Theme">
            <span>Theme</span>
            <div class="segmented">
              <button type="button" data-action="theme" data-theme="system" aria-pressed="\${state.themeMode === 'system'}">Auto</button>
              <button type="button" data-action="theme" data-theme="light" aria-pressed="\${state.themeMode === 'light'}">Light</button>
              <button type="button" data-action="theme" data-theme="dark" aria-pressed="\${state.themeMode === 'dark'}">Dark</button>
            </div>
          </div>
          <div class="actions">
            <button class="primary" type="button" data-action="save" \${state.saving || state.loading ? 'disabled' : ''}>Save</button>
            <button type="button" data-action="load" \${state.saving || state.loading ? 'disabled' : ''}>Reload</button>
            <button type="button" data-action="logout">Sign out</button>
          </div>
          \${state.status.message ? \`<div class="status \${escapeText(state.status.type)}" role="\${state.status.type === 'error' ? 'alert' : 'status'}">\${escapeText(state.status.message)}</div>\` : ''}
          <nav class="tenant-list" aria-label="Tenants">\${state.editable.tenants.map((item, index) => \`
            <button class="tenant-tab" type="button" data-action="select-tenant" data-index="\${index}" aria-current="\${item.tenantId === state.selectedTenantId}">
              <span>\${escapeText(item.displayName || item.tenantId)}</span>
              <small class="mono">\${escapeText(item.tenantId)}</small>
            </button>\`).join('')}</nav>
          <button type="button" data-action="add-tenant">Add Tenant</button>
        </aside>
        <main>
          <div class="toolbar">
            <div><strong>\${escapeText(tenant ? tenant.displayName : 'No tenant selected')}</strong><p class="meta">\${state.editable.tenants.length} tenants · \${totalClients} clients · \${totalUsers} users</p></div>
            \${tenant ? '<div class="actions"><button type="button" data-action="duplicate-tenant">Duplicate</button><button class="danger" type="button" data-action="remove-tenant">Delete Tenant</button></div>' : ''}
          </div>
          \${state.loading ? '<div class="empty">Loading configuration...</div>' : (!tenant ? '<div class="empty">Create a tenant to begin.</div>' : renderTenant(tenant, client, user))}
        </main>
        \${renderNamedSecretDialog()}\`;
      bind();
      const dialog = document.getElementById('named-secret-dialog');
      if (dialog) {
        dialog.addEventListener('cancel', (event) => {
          event.preventDefault();
          if (state.namedSecretDialog?.stage === 'create') {
            state.namedSecretDialog = null;
            render();
          }
        });
        dialog.showModal();
        requestAnimationFrame(() => {
          const isReveal = state.namedSecretDialog?.stage === 'reveal' || state.namedSecretDialog?.stage === 'emergency-reveal';
          const target = dialog.querySelector(isReveal ? '#named-secret-value' : '#named-secret-name');
          target?.focus();
          if (isReveal) target?.select();
        });
      }
    };
    // Renders tenant settings plus the client and user editor panels.
    const renderTenant = (tenant, client, user) => \`
      <section class="panel" aria-labelledby="tenant-settings-title">
        <div class="panel-header"><h2 id="tenant-settings-title">Tenant Settings</h2></div>
        <div class="panel-body">
          <div class="grid">
            <label>Tenant ID <input data-field="tenant.tenantId" value="\${escapeText(tenant.tenantId)}"></label>
            <label>Display Name <input data-field="tenant.displayName" value="\${escapeText(tenant.displayName)}"></label>
            <label>Session Lifetime Seconds <input data-field="tenant.sessionLifetimeSeconds" type="number" min="1" step="1" value="\${Number(tenant.sessionLifetimeSeconds || 1)}"></label>
            <label>Devices JSON <textarea data-field="tenant.devicesText" spellcheck="false">\${escapeText(tenant.devicesText || '[]')}</textarea></label>
          </div>
          <div class="checks">
            <label class="check"><input data-field="tenant.secure" type="checkbox" \${tenant.secure ? 'checked' : ''}> Secure login</label>
            <label class="check"><input data-field="tenant.enableSessions" type="checkbox" \${tenant.enableSessions ? 'checked' : ''}> Login sessions</label>
            <label class="check"><input data-field="tenant.twoFactorEnabled" type="checkbox" \${tenant.twoFactorEnabled ? 'checked' : ''}> 2FA enabled</label>
            <label class="check"><input data-field="tenant.twoFactorMandatory" type="checkbox" \${tenant.twoFactorMandatory ? 'checked' : ''}> 2FA mandatory</label>
            <label class="check"><input data-field="tenant.passkeysEnabled" type="checkbox" \${tenant.passkeysEnabled ? 'checked' : ''}> Passkeys enabled</label>
            <label class="check"><input data-field="tenant.passkeysMandatory" type="checkbox" \${tenant.passkeysMandatory ? 'checked' : ''}> Passkeys mandatory</label>
          </div>
          \${renderSharedAccounts(tenant)}
        </div>
      </section>
      <section class="panel" aria-labelledby="clients-title">
        <div class="panel-header"><h2 id="clients-title">Clients</h2><button type="button" data-action="add-client">Add Client</button></div>
        <div class="panel-body split">
          <div class="row-list">\${tenant.clients.map((item, index) => \`<button class="row-button" type="button" data-action="select-client" data-index="\${index}" aria-current="\${index === state.selectedClientIndex}"><strong>\${escapeText(item.clientId || 'New client')}</strong><small>\${(item.redirectUris || []).length} redirect URIs · \${item.enabled ? 'enabled' : 'disabled'}</small></button>\`).join('')}</div>
          \${client ? renderClient(client) : '<div class="empty">Select or add a client.</div>'}
        </div>
      </section>
      <section class="panel" aria-labelledby="users-title">
        <div class="panel-header"><h2 id="users-title">Users</h2><button type="button" data-action="add-user">Add User</button></div>
        <div class="panel-body split">
          <div class="row-list">\${tenant.users.map((item, index) => \`<button class="row-button" type="button" data-action="select-user" data-index="\${index}" aria-current="\${index === state.selectedUserIndex}"><strong>\${escapeText(item.name || 'New user')}</strong><small>\${escapeText(item.preferred_username || item.email || item.sub)}</small>\${renderAuthBadges(tenant, item)}</button>\`).join('')}</div>
          \${user ? renderUser(tenant, user) : '<div class="empty">Select or add a user.</div>'}
        </div>
      </section>\`;
    // Renders controls for sharing users from other tenants into the selected tenant.
    const renderSharedAccounts = (tenant) => {
      const options = shareUserOptions();
      if (!options.length) return '';
      const reference = selectedShareReference();
      const enabled = reference && (tenant.sharedUsers || []).some((entry) => entry.tenantId === reference.tenantId && entry.userSub === reference.userSub);
      return \`<div class="share-box"><strong>Shared Accounts</strong><label>Source User <select data-field="selectedShareUserKey"><option value="">Select a user</option>\${options.map((option) => \`<option value="\${escapeText(option.key)}" \${option.key === state.selectedShareUserKey ? 'selected' : ''}>\${escapeText(option.label)}</option>\`).join('')}</select></label>\${state.selectedShareUserKey ? \`<label class="check"><input type="checkbox" data-action="selected-share" \${enabled ? 'checked' : ''}> Share selected user with this tenant</label>\` : ''}</div>\`;
    };
    // Renders the selected client's editable fields.
    const renderClient = (client) => \`<div class="panel-body">
      <div class="grid"><label>Client ID <input data-field="client.clientId" value="\${escapeText(client.clientId)}"></label><div class="secret-row"><label>Legacy Client Secret <input data-field="client.clientSecret" autocomplete="new-password" value="\${escapeText(client.clientSecret || '')}"></label><button type="button" data-action="generate-client-secret">Generate</button></div></div>
      <div class="named-secrets">
        <div class="actions"><strong>Named Client Secrets</strong><button type="button" data-action="add-named-secret">Add Secret</button></div>
        <p class="meta">Secret values are shown once when created. Save configuration to apply changes.</p>
        \${configuredNamedSecrets(client).length ? \`<div class="named-secrets">\${configuredNamedSecrets(client).map((credential) => {
          const index = client.clientSecrets.indexOf(credential);
          return \`
          <div class="secret-item"><div><strong>\${escapeText(credential.name)}</strong><small>\${escapeText(secretSummary(client, credential.name))}</small></div><button class="danger" type="button" data-action="delete-named-secret" data-index="\${index}" aria-label="Delete secret \${escapeText(credential.name)}">Delete</button></div>
        \`;
        }).join('')}</div>\` : ''}
        \${apiManagedSecrets(client).map((credential) => \`<div class="secret-item"><div><strong>\${escapeText(credential.name)}</strong><small>\${escapeText(secretSummary(client, credential.name))}</small></div><div class="actions"><span class="secret-source">Rotation API</span><button type="button" data-action="emergency-rotate-secret" data-name="\${escapeText(credential.name)}" \${state.saving ? 'disabled' : ''}>Emergency Rotate</button><button class="danger" type="button" data-action="emergency-revoke-secret" data-name="\${escapeText(credential.name)}" \${state.saving ? 'disabled' : ''}>Revoke</button></div></div>\`).join('')}
        \${!configuredNamedSecrets(client).length && !apiManagedSecrets(client).length ? '<p class="meta">No named secrets configured.</p>' : ''}
      </div>
      <label>Named Secret Lifetime (days) <input data-field="client.clientSecretLifetimeDaysText" type="number" min="1" max="3650" step="1" placeholder="No expiry" value="\${escapeText(client.clientSecretLifetimeDaysText || '')}"></label>
      <p class="meta">Optional, maximum 3650 days. New secrets start their lifetime when activated; existing secrets start when you first save this setting. Leave blank for no expiry.</p>
      <label>Rotation API Allowed Names <textarea data-field="client.rotationAllowedNamesText" spellcheck="false" placeholder="dev&#10;prod">\${escapeText(client.rotationAllowedNamesText || '')}</textarea></label>
      <p class="meta">One name per line. These names authorize the client to request rotation tokens. Leave empty to disable API rotation for this client.</p>
      <div class="checks"><label class="check"><input data-field="client.enabled" type="checkbox" \${client.enabled ? 'checked' : ''}> Enabled</label></div>
      <label>Redirect URIs <textarea data-field="client.redirectUrisText" spellcheck="false">\${escapeText(client.redirectUrisText || '')}</textarea></label>
      <label>Allowed Scopes <textarea data-field="client.allowedScopesText" spellcheck="false">\${escapeText(client.allowedScopesText || '')}</textarea></label>
      <div class="actions"><button class="danger" type="button" data-action="remove-client">Delete Client</button></div>
    </div>\`;
    // Renders the create and one-time reveal stages for a named client secret.
    const renderNamedSecretDialog = () => {
      const secretDialog = state.namedSecretDialog;
      if (!secretDialog) return '';
      if (secretDialog.stage === 'reveal' || secretDialog.stage === 'emergency-reveal') {
        const emergency = secretDialog.stage === 'emergency-reveal';
        return \`<dialog id="named-secret-dialog" aria-labelledby="named-secret-title" aria-describedby="named-secret-description">
          <div class="secret-dialog-content">
            <h2 id="named-secret-title">\${emergency ? 'Emergency replacement secret' : 'Your new secret'}</h2>
            <p id="named-secret-description">\${emergency ? 'This secret is active now and previous versions were revoked immediately. Update the consuming workload with this value.' : 'Copy this value now. It will be hidden when you close this window.'}</p>
            <div class="secret-row"><label for="named-secret-value"><span>Secret for \${escapeText(secretDialog.name)}</span><input id="named-secret-value" class="secret-value" readonly value="\${escapeText(secretDialog.secret)}"></label><button type="button" data-action="copy-named-secret">Copy</button></div>
            <p role="status">\${escapeText(secretDialog.copyMessage || 'Store this value in a password manager or vault.')}</p>
            <div class="actions"><button class="primary" type="button" data-action="\${emergency ? 'confirm-emergency-copied' : 'confirm-copied'}">\${emergency ? 'I’ve stored it' : 'I’ve copied it'}</button></div>
          </div>
        </dialog>\`;
      }
      return \`<dialog id="named-secret-dialog" aria-labelledby="named-secret-title" aria-describedby="named-secret-description">
        <div class="secret-dialog-content">
          <h2 id="named-secret-title">Create named secret</h2>
          <p id="named-secret-description">Choose a short name for this credential. A secure value will be generated for you.</p>
          <label for="named-secret-name">Secret name<input id="named-secret-name" data-field="named-secret-name" maxlength="32" pattern="[A-Za-z0-9][A-Za-z0-9_-]*" autocomplete="off" spellcheck="false" value="\${escapeText(secretDialog.name)}" aria-describedby="named-secret-name-help"></label>
          <p id="named-secret-name-help">Use up to 32 letters, numbers, hyphens, or underscores. Names are case-insensitive.</p>
          \${secretDialog.error ? \`<div class="status error" role="alert">\${escapeText(secretDialog.error)}</div>\` : ''}
          <div class="actions"><button type="button" data-action="cancel-named-secret">Cancel</button><button class="primary" type="button" data-action="create-named-secret">Generate Secret</button></div>
        </div>
      </dialog>\`;
    };
    // Renders the selected user's editable fields and security actions.
    const renderUser = (tenant, user) => \`<div class="panel-body">
      <div class="share-box"><strong>Security Enrollment</strong>\${renderAuthBadges(tenant, user)}</div>
      <div class="grid"><label>Subject <input data-field="user.sub" value="\${escapeText(user.sub)}"></label><label>Name <input data-field="user.name" value="\${escapeText(user.name)}"></label><label>Email <input data-field="user.email" type="email" value="\${escapeText(user.email)}"></label><label>Preferred Username <input data-field="user.preferred_username" value="\${escapeText(user.preferred_username)}"></label></div>
      <label>Roles <textarea data-field="user.rolesText" spellcheck="false">\${escapeText(user.rolesText || '')}</textarea></label>
      <label>Claims JSON <textarea data-field="user.claimsText" spellcheck="false">\${escapeText(user.claimsText || '{}')}</textarea></label>
      <div class="secret-row"><label>New Password <input data-field="user.newPassword" autocomplete="new-password" type="\${user.showPassword ? 'text' : 'password'}" value="\${escapeText(user.newPassword || '')}"></label><button type="button" data-action="toggle-user-password">\${user.showPassword ? 'Hide' : 'Show'}</button><button type="button" data-action="generate-user-password">Generate</button><button type="button" data-action="copy-user-password" \${user.newPassword ? '' : 'disabled'}>Copy</button><button type="button" data-action="set-user-password" \${user.newPassword ? '' : 'disabled'}>Set</button></div>
      <div class="actions"><button type="button" data-action="reset-user-mfa">Reset 2FA</button><button type="button" data-action="reset-user-passkeys">Reset Passkeys</button></div>
      \${renderShareTargets(tenant, user)}
      <div class="actions"><button class="danger" type="button" data-action="remove-user">Delete User</button></div>
    </div>\`;
    // Renders checkboxes that share the selected user into other tenants.
    const renderShareTargets = (tenant, user) => {
      const targets = shareTargets();
      if (!targets.length) return '';
      return \`<div class="share-box"><strong>Share This User With</strong>\${targets.map((target, index) => {
        const checked = (target.sharedUsers || []).some((entry) => entry.tenantId === tenant.tenantId && entry.userSub === user.sub);
        return \`<label class="check"><input type="checkbox" data-action="user-share" data-index="\${index}" \${checked ? 'checked' : ''}> \${escapeText(target.displayName || target.tenantId)}</label>\`;
      }).join('')}</div>\`;
    };
    // Re-attaches listeners after every render.
    const bind = () => {
      document.querySelectorAll('[data-field]').forEach((element) => {
        const isTextControl = element.tagName === 'TEXTAREA' || (element.tagName === 'INPUT' && element.type !== 'checkbox');
        if (isTextControl) {
          element.addEventListener('input', (event) => updateField(event, false));
          if (element.dataset.field === 'named-secret-name') {
            element.addEventListener('keydown', (event) => {
              if (event.key === 'Enter') {
                event.preventDefault();
                createNamedSecret();
              }
            });
          }
        } else {
          element.addEventListener('change', (event) => updateField(event, true));
        }
      });
      document.querySelectorAll('[data-action]').forEach((element) => element.addEventListener('click', handleAction));
    };
    // Applies a changed form field to the editable state object.
    const updateField = (event, shouldRender = true) => {
      const field = event.currentTarget.dataset.field;
      const tenant = selectedTenant();
      const client = selectedClient();
      const user = selectedUser();
      const value = event.currentTarget.type === 'checkbox' ? event.currentTarget.checked : event.currentTarget.value;
      if (field === 'named-secret-name') {
        if (state.namedSecretDialog) {
          state.namedSecretDialog.name = value;
          state.namedSecretDialog.error = '';
        }
        return;
      }
      if (field === 'tenant.tenantId') { tenant.tenantId = value.trim(); state.selectedTenantId = tenant.tenantId; }
      if (field === 'tenant.displayName') tenant.displayName = value.trim();
      if (field === 'tenant.sessionLifetimeSeconds') tenant.sessionLifetimeSeconds = Number(value);
      if (field === 'tenant.devicesText') tenant.devicesText = value;
      if (field === 'tenant.secure') tenant.secure = value;
      if (field === 'tenant.enableSessions') tenant.enableSessions = value;
      if (field === 'tenant.twoFactorEnabled') tenant.twoFactorEnabled = value;
      if (field === 'tenant.twoFactorMandatory') { tenant.twoFactorMandatory = value; tenant.twoFactorEnabled = tenant.twoFactorEnabled || value; }
      if (field === 'tenant.passkeysEnabled') tenant.passkeysEnabled = value;
      if (field === 'tenant.passkeysMandatory') { tenant.passkeysMandatory = value; tenant.passkeysEnabled = tenant.passkeysEnabled || value; }
      if (field === 'client.clientId') client.clientId = value.trim();
      if (field === 'client.clientSecret') client.clientSecret = value;
      if (field === 'client.clientSecretLifetimeDaysText') client.clientSecretLifetimeDaysText = value;
      if (field === 'client.enabled') client.enabled = value;
      if (field === 'client.redirectUrisText') client.redirectUrisText = value;
      if (field === 'client.allowedScopesText') client.allowedScopesText = value;
      if (field === 'client.rotationAllowedNamesText') client.rotationAllowedNamesText = value;
      if (field === 'user.sub') user.sub = value.trim();
      if (field === 'user.name') user.name = value.trim();
      if (field === 'user.email') user.email = value.trim();
      if (field === 'user.preferred_username') user.preferred_username = value.trim();
      if (field === 'user.rolesText') user.rolesText = value;
      if (field === 'user.claimsText') user.claimsText = value;
      if (field === 'user.newPassword') {
        user.newPassword = value;
        const disabled = !value;
        const setButton = document.querySelector('[data-action="set-user-password"]');
        const copyButton = document.querySelector('[data-action="copy-user-password"]');
        if (setButton) setButton.disabled = disabled;
        if (copyButton) copyButton.disabled = disabled;
      }
      if (field === 'selectedShareUserKey') state.selectedShareUserKey = value;
      if (shouldRender) render();
    };
    // Dispatches toolbar/list/action button clicks to their behavior.
    const handleAction = async (event) => {
      const action = event.currentTarget.dataset.action;
      if (action === 'theme') return setTheme(event.currentTarget.dataset.theme);
      if (action === 'logout') { location.assign('/internal/oauth2/v2.0/logout?post_logout_redirect_uri=' + encodeURIComponent('/internal/admin')); return; }
      if (action === 'load') return load();
      if (action === 'save') return save();
      if (action === 'select-tenant') return selectTenant(Number(event.currentTarget.dataset.index));
      if (action === 'add-tenant') return addTenant();
      if (action === 'duplicate-tenant') return duplicateTenant();
      if (action === 'remove-tenant') return removeTenant();
      if (action === 'select-client') { state.selectedClientIndex = Number(event.currentTarget.dataset.index); return render(); }
      if (action === 'add-client') return addClient();
      if (action === 'add-named-secret') return openNamedSecretDialog();
      if (action === 'cancel-named-secret') { state.namedSecretDialog = null; return render(); }
      if (action === 'create-named-secret') return createNamedSecret();
      if (action === 'copy-named-secret') return copyNamedSecret();
      if (action === 'confirm-copied') return confirmNamedSecretCopied();
      if (action === 'confirm-emergency-copied') return confirmEmergencySecretCopied();
      if (action === 'emergency-rotate-secret') return emergencyRotateApiSecret(event.currentTarget.dataset.name);
      if (action === 'emergency-revoke-secret') return emergencyRevokeApiSecret(event.currentTarget.dataset.name);
      if (action === 'delete-named-secret') return deleteNamedSecret(Number(event.currentTarget.dataset.index));
      if (action === 'generate-client-secret') { selectedClient().clientSecret = 'az_mock-sk_' + randomBase64Url(24); return render(); }
      if (action === 'remove-client') return removeClient();
      if (action === 'select-user') { state.selectedUserIndex = Number(event.currentTarget.dataset.index); return render(); }
      if (action === 'add-user') return addUser();
      if (action === 'toggle-user-password') { selectedUser().showPassword = !selectedUser().showPassword; return render(); }
      if (action === 'generate-user-password') { selectedUser().newPassword = 'az_mock-pw_' + randomBase64Url(18); selectedUser().showPassword = true; return render(); }
      if (action === 'copy-user-password') {
        const password = selectedUser()?.newPassword;
        if (!password) return;
        try {
          await navigator.clipboard.writeText(password);
          state.status = { type: 'ok', message: 'Password copied to clipboard.' };
        } catch {
          state.status = { type: 'error', message: 'Clipboard copy failed. Reveal and copy the password manually.' };
        }
        return render();
      }
      if (action === 'set-user-password') return setUserPassword();
      if (action === 'reset-user-mfa') return resetUserMfa();
      if (action === 'reset-user-passkeys') return resetUserPasskeys();
      if (action === 'remove-user') return removeUser();
      if (action === 'user-share') return setUserShare(shareTargets()[Number(event.currentTarget.dataset.index)], event.currentTarget.checked);
      if (action === 'selected-share') return setSelectedShare(event.currentTarget.checked);
    };
    // Stores the selected theme preference and applies it to the document.
    const setTheme = (theme) => {
      state.themeMode = theme;
      if (theme === 'system') localStorage.removeItem('az_oidc_admin_theme');
      else localStorage.setItem('az_oidc_admin_theme', theme);
      if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
      else delete document.documentElement.dataset.theme;
      render();
    };
    // Loads the redacted config and CSRF token from the admin API.
    const load = async () => {
      state.loading = true; state.status = { type: '', message: '' }; render();
      try {
        const response = await fetch('/internal/admin/api/config');
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error_description || 'Unable to load config');
        state.editable = decorate(payload.config);
        state.authStatus = payload.authStatus || {};
        state.csrfToken = payload.csrfToken || '';
        state.selectedTenantId = state.editable.tenants[0]?.tenantId || '';
        state.selectedClientIndex = 0; state.selectedUserIndex = 0; state.selectedShareUserKey = '';
      } catch (error) {
        state.status = { type: 'error', message: error.message };
      } finally {
        state.loading = false; render();
      }
    };
    // Saves the edited config through the admin API.
    const save = async () => {
      state.saving = true; state.status = { type: '', message: '' }; render();
      try {
        const response = await fetch('/internal/admin/api/config', { method: 'PUT', headers: adminJsonHeaders(), body: JSON.stringify({ config: clean(state.editable) }) });
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error_description || 'Unable to save config');
        state.editable = decorate(payload.config);
        state.authStatus = payload.authStatus || state.authStatus;
        state.status = { type: 'ok', message: 'Configuration saved.' };
      } catch (error) {
        state.status = { type: 'error', message: error.message };
      } finally {
        state.saving = false; render();
      }
    };
    // Selects a tenant and resets child selections.
    const selectTenant = (index) => {
      state.selectedTenantId = state.editable.tenants[index]?.tenantId || '';
      state.selectedClientIndex = 0; state.selectedUserIndex = 0; state.selectedShareUserKey = ''; render();
    };
    // Adds a tenant with one default client and one default user.
    const addTenant = () => {
      const suffix = Math.random().toString(36).slice(2, 6);
      const tenant = decorate({ tenants: [blankTenant()] }).tenants[0];
      tenant.clients.push({ clientId: 'client-' + suffix, rotationAllowedNames: [], rotationAllowedNamesText: '', clientSecretLifetimeDaysText: '', rotationSecretMetadata: [], redirectUris: ['http://localhost:5173/auth/callback'], redirectUrisText: 'http://localhost:5173/auth/callback', allowedScopes: ['openid', 'profile', 'email'], allowedScopesText: 'openid profile email', enabled: true });
      tenant.users.push({ sub: 'user-' + suffix, name: 'New User', email: 'user-' + suffix + '@example.test', preferred_username: 'user-' + suffix + '@example.test', roles: [], rolesText: '', claims: {}, claimsText: '{}', newPassword: '' });
      state.editable.tenants.push(tenant);
      state.selectedTenantId = tenant.tenantId; render();
    };
    // Copies the selected tenant as a starting point for a new tenant.
    const duplicateTenant = () => {
      const tenant = clone(selectedTenant());
      tenant.tenantId += '-copy'; tenant.displayName += ' Copy';
      for (const client of tenant.clients) {
        client.clientSecret = '';
        client.clientSecrets = [];
        client.rotationSecretMetadata = [];
      }
      state.editable.tenants.push(tenant);
      state.selectedTenantId = tenant.tenantId;
      state.status = { type: 'ok', message: 'Tenant duplicated. Configure new client secrets before saving if needed.' };
      render();
    };
    // Removes the selected tenant after confirmation.
    const removeTenant = () => {
      if (!confirm('Delete this tenant from the config?')) return;
      state.editable.tenants = state.editable.tenants.filter((tenant) => tenant !== selectedTenant());
      state.selectedTenantId = state.editable.tenants[0]?.tenantId || ''; render();
    };
    // Adds a client to the selected tenant.
    const addClient = () => {
      const suffix = Math.random().toString(36).slice(2, 6);
      selectedTenant().clients.push({ clientId: 'client-' + suffix, clientSecret: '', clientSecrets: [], rotationAllowedNames: [], rotationAllowedNamesText: '', clientSecretLifetimeDaysText: '', rotationSecretMetadata: [], redirectUris: ['http://localhost:5173/auth/callback'], redirectUrisText: 'http://localhost:5173/auth/callback', allowedScopes: ['openid', 'profile', 'email'], allowedScopesText: 'openid profile email', enabled: true });
      state.selectedClientIndex = selectedTenant().clients.length - 1; render();
    };
    // Opens the named-secret creation dialog for the selected client.
    const openNamedSecretDialog = () => {
      const client = selectedClient();
      if (!client) return;
      client.clientSecrets = client.clientSecrets || [];
      if (client.clientSecrets.length >= 20) {
        state.status = { type: 'error', message: 'A client can have at most 20 named secrets.' };
        return render();
      }
      state.namedSecretDialog = { stage: 'create', name: '', secret: '', error: '', copyMessage: '' };
      render();
    };
    // Validates a new name, generates its value, and moves to the one-time reveal.
    const createNamedSecret = () => {
      const client = selectedClient();
      const secretDialog = state.namedSecretDialog;
      if (!client || !secretDialog || secretDialog.stage !== 'create') return;
      const name = secretDialog.name.trim().toLowerCase();
      client.clientSecrets = client.clientSecrets || [];
      if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name)) {
        secretDialog.error = 'Enter a name of 1–32 letters, numbers, hyphens, or underscores. Start with a letter or number.';
        return render();
      }
      if (client.clientSecrets.some((credential) => credential.name.toLowerCase() === name)) {
        secretDialog.error = 'A secret with this name already exists for the client.';
        return render();
      }
      if (client.clientSecrets.length >= 20) {
        secretDialog.error = 'A client can have at most 20 named secrets.';
        return render();
      }
      secretDialog.name = name;
      secretDialog.secret = 'az_mock-sk_' + randomBase64Url(32);
      secretDialog.stage = 'reveal';
      secretDialog.error = '';
      render();
    };
    // Copies the one-time value when clipboard access is available.
    const copyNamedSecret = async () => {
      const secretDialog = state.namedSecretDialog;
      if (!secretDialog || (secretDialog.stage !== 'reveal' && secretDialog.stage !== 'emergency-reveal')) return;
      try {
        await navigator.clipboard.writeText(secretDialog.secret);
        secretDialog.copyMessage = 'Copied to clipboard. Store it in a password manager or vault.';
      } catch {
        secretDialog.copyMessage = 'Clipboard access is unavailable. Select and copy the value above.';
      }
      render();
    };
    // Replaces an API-managed value immediately and shows the new value once.
    const emergencyRotateApiSecret = async (name) => {
      const tenant = selectedTenant();
      const client = selectedClient();
      if (!tenant || !client || !confirm('Emergency rotate "' + name + '" now? All previous versions and outstanding rotation capabilities will be revoked immediately, without a grace period. The new secret will become active before you can update its consumers.')) return;
      state.saving = true;
      state.status = { type: '', message: '' };
      render();
      try {
        const response = await fetch('/internal/admin/api/client-secrets/emergency-rotate', {
          method: 'POST',
          headers: adminJsonHeaders(),
          body: JSON.stringify({ tenant_id: tenant.tenantId, client_id: client.clientId, name })
        });
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error_description || 'Unable to emergency rotate this secret');
        state.saving = false;
        state.namedSecretDialog = { stage: 'emergency-reveal', name, tenantId: tenant.tenantId, clientId: client.clientId, secret: payload.client_secret, copyMessage: 'The replacement is active. Store it in the manager and update the consuming workload now.' };
        render();
      } catch (error) {
        state.saving = false;
        state.status = { type: 'error', message: error.message };
        render();
      }
    };
    // Revokes all API-managed versions immediately, including any pending rotation.
    const emergencyRevokeApiSecret = async (name) => {
      const tenant = selectedTenant();
      const client = selectedClient();
      if (!tenant || !client || !confirm('Immediately revoke every version of "' + name + '" and its outstanding rotation capabilities? If this is the client’s only current credential, client authentication will stop until a replacement is added.')) return;
      state.saving = true;
      state.status = { type: '', message: '' };
      render();
      try {
        const response = await fetch('/internal/admin/api/client-secrets/emergency-revoke', {
          method: 'POST',
          headers: adminJsonHeaders(),
          body: JSON.stringify({ tenant_id: tenant.tenantId, client_id: client.clientId, name })
        });
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error_description || 'Unable to emergency revoke this secret');
        state.saving = false;
        await load();
        restoreClientSelection(tenant.tenantId, client.clientId);
        state.status = { type: 'ok', message: 'All versions of "' + name + '" and their rotation capabilities are revoked.' };
        render();
      } catch (error) {
        state.saving = false;
        state.status = { type: 'error', message: error.message };
        render();
      }
    };
    // Closes the one-time emergency reveal after the admin confirms storage.
    const confirmEmergencySecretCopied = async () => {
      const secretDialog = state.namedSecretDialog;
      if (!secretDialog || secretDialog.stage !== 'emergency-reveal') return;
      const name = secretDialog.name;
      const tenantId = secretDialog.tenantId;
      const clientId = secretDialog.clientId;
      state.namedSecretDialog = null;
      await load();
      if (tenantId && clientId) restoreClientSelection(tenantId, clientId);
      state.status = { type: 'ok', message: 'Emergency replacement for "' + name + '" is active. Previous versions were revoked immediately.' };
      render();
    };
    // Adds the generated credential to the pending config after the user confirms copying it.
    const confirmNamedSecretCopied = () => {
      const client = selectedClient();
      const secretDialog = state.namedSecretDialog;
      if (!client || !secretDialog || secretDialog.stage !== 'reveal') return;
      client.clientSecrets = client.clientSecrets || [];
      client.clientSecrets.push({ name: secretDialog.name, secret: secretDialog.secret });
      state.namedSecretDialog = null;
      state.status = { type: 'ok', message: 'Named secret "' + secretDialog.name + '" added. Save configuration to apply it.' };
      render();
    };
    // Deletes a named credential from the pending client config.
    const deleteNamedSecret = (index) => {
      const client = selectedClient();
      const credential = client?.clientSecrets?.[index];
      if (!client || !credential) return;
      if (!confirm('Delete named secret "' + credential.name + '"? Client requests using it will no longer authenticate after you save.')) return;
      client.clientSecrets.splice(index, 1);
      state.status = { type: 'ok', message: 'Named secret "' + credential.name + '" removed. Save configuration to apply it.' };
      render();
    };
    // Removes the selected client after confirmation.
    const removeClient = () => {
      if (!confirm('Delete this client?')) return;
      selectedTenant().clients.splice(state.selectedClientIndex, 1);
      state.selectedClientIndex = Math.max(0, state.selectedClientIndex - 1); render();
    };
    // Adds a user to the selected tenant.
    const addUser = () => {
      const suffix = Math.random().toString(36).slice(2, 6);
      selectedTenant().users.push({ sub: 'user-' + suffix, name: 'New User', email: 'user-' + suffix + '@example.test', preferred_username: 'user-' + suffix + '@example.test', roles: [], rolesText: '', claims: {}, claimsText: '{}', newPassword: '' });
      state.selectedUserIndex = selectedTenant().users.length - 1; render();
    };
    // Removes the selected user after confirmation.
    const removeUser = () => {
      if (!confirm('Delete this user?')) return;
      selectedTenant().users.splice(state.selectedUserIndex, 1);
      state.selectedUserIndex = Math.max(0, state.selectedUserIndex - 1); render();
    };
    // Sends the pending password field to the password API without saving it in config.
    const setUserPassword = async () => {
      const tenant = selectedTenant(); const user = selectedUser();
      if (!tenant || !user?.newPassword) return;
      try {
        const response = await fetch('/internal/admin/api/passwords', { method: 'POST', headers: adminJsonHeaders(), body: JSON.stringify({ tenant_id: tenant.tenantId, user_sub: user.sub, password: user.newPassword }) });
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error_description || 'Unable to set password');
        user.newPassword = ''; user.showPassword = false; state.status = { type: 'ok', message: 'Password updated.' };
      } catch (error) {
        state.status = { type: 'error', message: error.message };
      }
      render();
    };
    // Removes the selected user's TOTP enrollment.
    const resetUserMfa = async () => {
      const tenant = selectedTenant(); const user = selectedUser();
      if (!tenant || !user || !confirm('Reset the authenticator enrollment for this user?')) return;
      try {
        const response = await fetch('/internal/admin/api/mfa', { method: 'DELETE', headers: adminJsonHeaders(), body: JSON.stringify({ tenant_id: tenant.tenantId, user_sub: user.sub }) });
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error_description || 'Unable to reset 2FA');
        setUserAuthStatus(tenant, user, { mfa: false });
        state.status = { type: 'ok', message: payload.deleted ? '2FA enrollment reset.' : 'No 2FA enrollment existed.' };
      } catch (error) {
        state.status = { type: 'error', message: error.message };
      }
      render();
    };
    // Removes all passkeys registered for the selected user.
    const resetUserPasskeys = async () => {
      const tenant = selectedTenant(); const user = selectedUser();
      if (!tenant || !user || !confirm('Reset all passkeys for this user?')) return;
      try {
        const response = await fetch('/internal/admin/api/passkeys', { method: 'DELETE', headers: adminJsonHeaders(), body: JSON.stringify({ tenant_id: tenant.tenantId, user_sub: user.sub }) });
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error_description || 'Unable to reset passkeys');
        setUserAuthStatus(tenant, user, { passkey: false });
        state.status = { type: 'ok', message: payload.deleted ? 'Passkeys reset.' : 'No passkeys existed.' };
      } catch (error) {
        state.status = { type: 'error', message: error.message };
      }
      render();
    };
    // Toggles whether the selected user is shared into a target tenant.
    const setUserShare = (targetTenant, checked) => {
      const tenant = selectedTenant(); const user = selectedUser();
      if (!tenant || !user || !targetTenant) return;
      targetTenant.sharedUsers = (targetTenant.sharedUsers || []).filter((entry) => !(entry.tenantId === tenant.tenantId && entry.userSub === user.sub));
      if (checked) targetTenant.sharedUsers.push({ tenantId: tenant.tenantId, userSub: user.sub });
      render();
    };
    // Parses the source tenant/user selected in the shared-account dropdown.
    const selectedShareReference = () => {
      const [tenantId, ...userSubParts] = String(state.selectedShareUserKey || '').split(':');
      const userSub = userSubParts.join(':');
      return tenantId && userSub ? { tenantId, userSub } : undefined;
    };
    // Toggles the selected source user as shared into the current tenant.
    const setSelectedShare = (checked) => {
      const reference = selectedShareReference(); const tenant = selectedTenant();
      if (!tenant || !reference) return;
      tenant.sharedUsers = (tenant.sharedUsers || []).filter((entry) => !(entry.tenantId === reference.tenantId && entry.userSub === reference.userSub));
      if (checked) tenant.sharedUsers.push(reference);
      render();
    };
    // Updates runtime auth status after reset actions without waiting for a full reload.
    const setUserAuthStatus = (tenant, user, patch) => {
      state.authStatus[tenant.tenantId] = state.authStatus[tenant.tenantId] || {};
      state.authStatus[tenant.tenantId][user.sub] = { ...userAuthStatus(tenant, user), ...patch };
    };
    // Adds JSON and CSRF headers required by admin mutation endpoints.
    const adminJsonHeaders = () => ({ 'content-type': 'application/json', 'x-csrf-token': state.csrfToken });
    setTheme(state.themeMode);
    load();
  </script>
</body>
</html>`;
}

/**
 * Renders setup guidance when the internal admin tenant is missing or invalid.
 */
export function renderAdminSetupPage(message: string, example: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>OIDC Admin Setup</title>
  <style>
    :root { color-scheme: dark; font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #101319; color: #eef4fb; }
    body { margin: 0; min-height: 100dvh; display: grid; place-items: center; padding: 20px; }
    main { width: min(900px, 100%); border: 1px solid #344156; border-radius: 8px; background: #171d26; padding: 18px; display: grid; gap: 14px; }
    h1 { margin: 0; font-size: 22px; }
    p { margin: 0; color: #a9b6c8; }
    pre { margin: 0; padding: 14px; border-radius: 8px; border: 1px solid #344156; background: #0d1118; overflow: auto; color: #d8e2f0; }
  </style>
</head>
<body>
  <main>
    <h1>Admin UI is not configured</h1>
    <p>${escapeHtml(message)}</p>
    <p>Add an internal tenant like this to your config and set its password through the password endpoint.</p>
    <pre>${escapeHtml(example)}</pre>
  </main>
</body>
</html>`;
}

/**
 * Escapes dynamic text before placing it in server-rendered admin HTML.
 */
function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}
