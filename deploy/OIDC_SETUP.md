# OpenID Connect (OIDC) Single Sign-On Setup Guide

This guide walks through enabling OIDC Single Sign-On (SSO) on **Samba & AD Console** using standard Authorization Code + PKCE (`S256`) with JWKS signature verification and automatic group-to-role mapping.

---

## Quick Overview of How It Works

1. Users click **Sign in with \<Provider\>** on the console login page.
2. The server fetches your provider's `/.well-known/openid-configuration`, creates a single-use CSRF `state`, browser-bound nonce cookie, ID token `nonce`, and PKCE `S256` challenge, and opens the provider login screen.
3. Your Identity Provider redirects back to `/auth/callback`.
4. The server validates `state`, exchanges the authorization `code` with `client_secret` (or PKCE-only for public clients), verifies the ID token signature against your provider's JWKS keys, checks `iss`, `aud`, `exp`, `nbf`, and `nonce`, and maps groups to console roles:
   - First matches `OIDC_ADMIN_GROUPS` → full `admin` access.
   - Next matches enabled rules in **UI Access Control** (same groups you already use for Active Directory).
   - Optionally restricts sign-in to `OIDC_ALLOWED_GROUPS`.
   - Falls back to `OIDC_DEFAULT_ROLE` (`none` by default — fails closed).
5. The server issues a standard in-memory Bearer session token via a single-use, `Origin`-checked `HttpOnly` handoff cookie (tokens never appear in URLs or `postMessage`).

---

## Option A: AI Studio Preview Setup

1. **Register BOTH callback URLs in your Identity Provider:**
   - **Development URL:**
     `https://ais-dev-v3ry27n2ct7q5ynfeovbor-729635801489.us-west2.run.app/auth/callback`
   - **Shared / Deployed URL:**
     `https://ais-pre-v3ry27n2ct7q5ynfeovbor-729635801489.us-west2.run.app/auth/callback`

2. **Add these secrets in AI Studio (`Settings > Secrets`):**
   - `OIDC_ISSUER` — Your provider issuer URL (e.g. `https://auth.example.com/application/o/samba/`)
   - `OIDC_CLIENT_ID` — OAuth/OIDC Client ID
   - `OIDC_CLIENT_SECRET` — OAuth/OIDC Client Secret (optional for public PKCE clients)
   - `OIDC_PROVIDER_NAME` — Label shown on the button (e.g. `Authentik`, `Keycloak`, `Entra ID`)
   - `OIDC_ADMIN_GROUPS` — Comma-separated group names granted full admin access (e.g. `Domain Admins,samba-admins`)
   - *(Optional)* `OIDC_SCOPES`, `OIDC_GROUPS_CLAIM`, `OIDC_USERNAME_CLAIM`, `OIDC_ALLOWED_GROUPS`, `OIDC_DEFAULT_ROLE`, `OIDC_TOKEN_AUTH_METHOD`, `OIDC_DISABLE_LOCAL_LOGIN`

3. Open the app and click **Sign in with \<Provider\>**.

> Note: Always test on the `*.run.app` origin shown above so callback origin checks and popup messaging match exactly.

---

## Option B: Automated Ubuntu App Server Setup (Single Server)

Fill in the variables at the top and run the block on your Samba console host. The script (`deploy/setup-oidc.sh`):
- Validates your `OIDC_ISSUER` and fetches `/.well-known/openid-configuration`
- Creates a timestamped backup of `/etc/samba-console/samba-console.env`
- Atomically merges OIDC settings (preserving all existing keys and setting `chmod 600`)
- Never prints or exposes `OIDC_CLIENT_SECRET` on process command lines
- Restarts `samba-console.service` and verifies `/api/auth/oidc/status`

```bash
# === 1. SET YOUR VARIABLES HERE ===
export APP_URL="https://samba-admin.example.com"          # Public HTTPS URL users open
export OIDC_PROVIDER_NAME="Authentik"                     # Button label on login page
export OIDC_ISSUER="https://auth.example.com/application/o/samba/"
export OIDC_CLIENT_ID="replace-with-client-id"
read -rs -p "OIDC Client Secret (Enter if public PKCE): " OIDC_CLIENT_SECRET && echo
export OIDC_CLIENT_SECRET
export OIDC_SCOPES="openid profile email groups"
export OIDC_USERNAME_CLAIM="preferred_username"
export OIDC_GROUPS_CLAIM="groups"                         # Keycloak roles: "realm_access.roles"
export OIDC_ADMIN_GROUPS="Domain Admins,samba-admins"     # Full console admin groups
export OIDC_ALLOWED_GROUPS=""                             # Optional hard allowlist
export OIDC_DEFAULT_ROLE="none"                           # none | readonly | operator | admin
export OIDC_TOKEN_AUTH_METHOD="client_secret_post"        # client_secret_post | client_secret_basic | none
export OIDC_DISABLE_LOCAL_LOGIN="false"                   # Set "true" ONLY after verifying SSO works!

# === 2. AUTOMATED APPLY (preview first with --dry-run) ===
sudo -E bash /opt/samba-console/deploy/setup-oidc.sh --dry-run
sudo -E bash /opt/samba-console/deploy/setup-oidc.sh
```

---

## Option C: Automated Multi-Server Fleet Rollout (SSH)

If you manage multiple Samba console app servers (`dc01`, `dc02`, `fs01`, etc.), run this once from your admin workstation. Each server automatically receives its own `APP_URL`, backup, `chmod 600` env file, restart, and health check.

### Same domain pattern across servers (`https://{host}`)

```bash
# === 1. SET YOUR VARIABLES HERE ===
export SSH_USER="root"                                    # Or a sudo user
export SSH_PORT="22"
export SSH_TARGETS="dc01.example.com dc02.example.com fs01.example.com"
export APP_URL_TEMPLATE="https://{host}"                  # Produces https://dc01.example.com, etc.

export OIDC_PROVIDER_NAME="Keycloak"
export OIDC_ISSUER="https://sso.example.com/realms/corp"
export OIDC_CLIENT_ID="samba-console"
read -rs -p "OIDC Client Secret: " OIDC_CLIENT_SECRET && echo
export OIDC_CLIENT_SECRET
export OIDC_GROUPS_CLAIM="groups"
export OIDC_ADMIN_GROUPS="Domain Admins,samba-admins"
export OIDC_DEFAULT_ROLE="none"
export OIDC_DISABLE_LOCAL_LOGIN="false"

# === 2. PREVIEW & APPLY ACROSS ALL SERVERS ===
bash deploy/setup-oidc.sh --dry-run
bash deploy/setup-oidc.sh
```

### Custom URL per server (`host=https://custom-url`)

```bash
export SSH_TARGETS="10.20.1.10=https://dc01.corp.example.com 10.20.1.20=https://files.corp.example.com"
```

### Quick standalone one-liner (even before pulling the latest repo on targets)

If a server doesn't yet have `/opt/samba-console/deploy/setup-oidc.sh` copied locally, running `bash deploy/setup-oidc.sh` from your workstation still works because it streams the configuration script over SSH directly.

---

## Identity Provider Quick Setup

For every provider below, register the exact Redirect URI:

```text
https://<your-console-host>/auth/callback
```

### 1. Authentik
- **Application / Provider**: Create an **OAuth2/OpenID Provider**
  - Client type: `Confidential` (or `Public` with no secret)
  - Redirect URIs: `https://<your-console-host>/auth/callback` (exact match)
  - Scopes: `openid`, `profile`, `email`, and ensure a `groups` property mapping is attached
  - Signing key: Select your RSA/EC certificate (RS256/ES256)
- **Variables**:
  ```bash
  OIDC_PROVIDER_NAME="Authentik"
  OIDC_ISSUER="https://auth.example.com/application/o/<app-slug>/"
  OIDC_GROUPS_CLAIM="groups"
  OIDC_USERNAME_CLAIM="preferred_username"
  OIDC_TOKEN_AUTH_METHOD="client_secret_post"
  ```

### 2. Keycloak
- **Client**: Create a new **OpenID Connect** client (`samba-console`)
  - Client authentication: `ON` (for confidential) or `OFF` (for public PKCE)
  - Standard flow: `ON`
  - PKCE Code Challenge Method: `S256`
  - Valid redirect URIs: `https://<your-console-host>/auth/callback`
- **Groups Mapper**: Client → *Client scopes* → *Dedicated scope* → *Add mapper* → **Group Membership** (Token Claim Name: `groups`, **Full group path**: `OFF`).
  - *(Or use realm roles instead by setting `OIDC_GROUPS_CLAIM="realm_access.roles"`.)*
- **Variables**:
  ```bash
  OIDC_PROVIDER_NAME="Keycloak"
  OIDC_ISSUER="https://sso.example.com/realms/<realm>"
  OIDC_GROUPS_CLAIM="groups"
  OIDC_TOKEN_AUTH_METHOD="client_secret_basic"
  ```

### 3. Microsoft Entra ID (Azure AD)
- **App Registration**:
  - Platform: **Web** → Redirect URI: `https://<your-console-host>/auth/callback`
  - Certificates & secrets → New client secret
  - Token configuration → **Add groups claim** (choose Security groups, emit `sAMAccountName` or Group IDs)
- **Variables**:
  ```bash
  OIDC_PROVIDER_NAME="Microsoft Entra ID"
  OIDC_ISSUER="https://login.microsoftonline.com/<TENANT_ID>/v2.0"
  OIDC_SCOPES="openid profile email"
  OIDC_GROUPS_CLAIM="groups"
  OIDC_USERNAME_CLAIM="preferred_username"
  OIDC_TOKEN_AUTH_METHOD="client_secret_post"
  ```

### 4. Okta
- **Application**: Create **OIDC - OpenID Connect** → **Web Application**
  - Sign-in redirect URI: `https://<your-console-host>/auth/callback`
  - Sign-on → OpenID Connect ID Token → **Groups claim filter**: `groups` (e.g. matches regex `.*`)
- **Variables**:
  ```bash
  OIDC_PROVIDER_NAME="Okta"
  OIDC_ISSUER="https://<your-domain>.okta.com/oauth2/default"
  OIDC_SCOPES="openid profile email groups"
  OIDC_GROUPS_CLAIM="groups"
  OIDC_TOKEN_AUTH_METHOD="client_secret_basic"
  ```

### 5. Google Cloud / Google Workspace OIDC
- **OAuth Client ID** (Web application):
  - Authorized redirect URI: `https://<your-console-host>/auth/callback`
- Note: Standard Google OIDC tokens do not emit Workspace groups directly unless synced, so set `OIDC_DEFAULT_ROLE="readonly"` (or configure an IdP/broker) or restrict via `OIDC_USERNAME_CLAIM="email"`.
- **Variables**:
  ```bash
  OIDC_PROVIDER_NAME="Google"
  OIDC_ISSUER="https://accounts.google.com"
  OIDC_SCOPES="openid profile email"
  OIDC_USERNAME_CLAIM="email"
  OIDC_TOKEN_AUTH_METHOD="client_secret_post"
  OIDC_FETCH_USERINFO="true"
  ```

---

## Nginx Reverse Proxy Configuration

Ensure Nginx forwards HTTPS scheme and provides enough buffer space for OIDC headers/cookies. Apply this helper on your app server:

```bash
NGINX_SITE="/etc/nginx/sites-available/samba-console"
if [[ -f "${NGINX_SITE}" ]] && ! grep -q "proxy_buffer_size" "${NGINX_SITE}"; then
  sudo cp -p "${NGINX_SITE}" "${NGINX_SITE}.bak.$(date +%Y%m%d%H%M%S)"
  sudo sed -i '/proxy_set_header X-Forwarded-Proto/a\        proxy_set_header X-Forwarded-Host $host;\n        proxy_buffer_size 16k;\n        proxy_buffers 4 32k;' "${NGINX_SITE}"
  sudo nginx -t && sudo systemctl reload nginx
fi
```

---

## Verification, Disable & Rollback

### Verify live OIDC status & logs
```bash
# Check active non-secret OIDC config
PORT="$(grep -E '^PORT=' /etc/samba-console/samba-console.env | cut -d= -f2 || echo 3000)"
curl -sS "http://127.0.0.1:${PORT}/api/auth/oidc/status" | jq .

# Inspect recent console auth logs
sudo journalctl -u samba-console -n 50 --no-pager
```

### Enforce SSO-only (after confirming your SSO admin login works!)
```bash
ENV_FILE="/etc/samba-console/samba-console.env"
sudo sed -i 's/^OIDC_DISABLE_LOCAL_LOGIN=.*/OIDC_DISABLE_LOCAL_LOGIN=true/' "${ENV_FILE}"
grep -q '^OIDC_DISABLE_LOCAL_LOGIN=' "${ENV_FILE}" || echo 'OIDC_DISABLE_LOCAL_LOGIN=true' | sudo tee -a "${ENV_FILE}" >/dev/null
sudo systemctl restart samba-console
```

### Instant rollback (disable OIDC & restore local password login)
```bash
sudo bash /opt/samba-console/deploy/setup-oidc.sh --disable
```

Or restore the most recent timestamped backup:
```bash
LATEST_BAK="$(ls -t /etc/samba-console/samba-console.env.bak.* | head -n 1)"
sudo cp -p "${LATEST_BAK}" /etc/samba-console/samba-console.env
sudo chmod 600 /etc/samba-console/samba-console.env
sudo systemctl restart samba-console
```

---

## Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `Invalid or expired SSO state` | Cookie blocked, `APP_URL` mismatch, or browser took >10 min | Verify `APP_URL` matches the exact browser origin (with `https://`), confirm Nginx sends `X-Forwarded-Proto https`, and allow cookies for the site. |
| `redirect_uri_mismatch` | Provider redirect URI differs from `${APP_URL}/auth/callback` | Copy the exact URI shown in **Settings → SSO (OIDC)** into your IdP (no trailing slash, exact scheme/host/port). |
| `not a member of any group authorized` | Group claim missing or not mapped | Verify `OIDC_GROUPS_CLAIM` (e.g. `groups` vs `realm_access.roles`), confirm the group is in `OIDC_ADMIN_GROUPS` or **UI Access Control**, and check **Audit Log** for the received groups. |
| `OIDC discovery failed` | Server cannot reach IdP over HTTPS or untrusted CA | Test with `curl -v "$OIDC_ISSUER/.well-known/openid-configuration"` on the server; add internal CA cert via `NODE_EXTRA_CA_CERTS` in `samba-console.env` if using a private CA. |
| `Forbidden origin` after callback | `APP_URL` differs from the domain in the browser address bar | Open the console using the exact `APP_URL` origin configured in `samba-console.env`. |
| Popup blocked | Browser blocked `window.open` | Allow popups for the console URL, or complete login via the full-page redirect fallback. |
