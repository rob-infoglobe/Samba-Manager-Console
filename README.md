# Samba & AD Console

Web management console for Samba Active Directory Domain Controllers, AD member servers, and standalone SMB file servers on Ubuntu 24.04 / 26.04 LTS.

---

## Quick Install (Single Command)

```bash
curl -fsSL https://raw.githubusercontent.com/rob-infoglobe/Samba-Manager-Console/main/deploy/bootstrap.sh | sudo bash -s -- --repo rob-infoglobe/Samba-Manager-Console
```

What this single command does:
1. Downloads the latest release archive from GitHub into a temporary directory (no manual `git clone` required).
2. Installs only missing Ubuntu packages (`samba`, `smbclient`, `winbind`, `krb5-user`, `ldb-tools`, `acl`, `msitools`, `dnsutils`, Node.js 22 LTS, etc.).
3. Prompts you interactively for `/etc/samba-console/samba-console.env` values (pressing **Enter** accepts each default).
4. Builds the production bundle, installs the `systemd` unit, and starts `samba-console`.

### Optional Flags

```bash
# Unattended install using default config values
curl -fsSL https://raw.githubusercontent.com/rob-infoglobe/Samba-Manager-Console/main/deploy/bootstrap.sh | sudo bash -s -- --repo rob-infoglobe/Samba-Manager-Console --non-interactive

# Pin a specific branch, tag, or commit
curl -fsSL https://raw.githubusercontent.com/rob-infoglobe/Samba-Manager-Console/main/deploy/bootstrap.sh | sudo bash -s -- --repo rob-infoglobe/Samba-Manager-Console --ref main

# Force dependency reinstall, rebuild, and service restart
curl -fsSL https://raw.githubusercontent.com/rob-infoglobe/Samba-Manager-Console/main/deploy/bootstrap.sh | sudo bash -s -- --repo rob-infoglobe/Samba-Manager-Console --force
```

---

## Updating an Existing Server

Re-run the exact same install command above. The installer is **idempotent**:
- Already-installed system packages and Node.js are skipped.
- Existing settings in `/etc/samba-console/samba-console.env` are preserved (it only prompts for newly added keys that are missing).
- The app is only rebuilt and the service restarted when source files, dependencies, config, or the systemd unit changed.

---

## Configuration Reference (`/etc/samba-console/samba-console.env`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `NODE_ENV` | `production` | Runtime environment (`production` or `development`). |
| `PORT` | `3000` | TCP port the web console listens on. |
| `BIND_ADDRS` | `127.0.0.1` | Comma-separated local IPv4/IPv6 addresses to bind (use `127.0.0.1` behind Nginx/Caddy). |
| `SAMBA_MODE` | `live` | `live` (real host commands), `auto`, or `simulator`. |
| `SMB_CONF_PATH` | `/etc/samba/smb.conf` | Path to Samba configuration file. |
| `SAMBA_UI_ADMIN_PASSWORD` | *(blank)* | Optional override password for Unix `root` login (leave blank to set it in the web UI on first sign-in). |
| `ALLOWED_HOSTS` | *(blank)* | Comma-separated CIDR list permitted to access web UI routes (blank = allow all). |
| `ALLOWED_API_HOSTS` | *(blank)* | Comma-separated CIDR list permitted to call `/api/*` endpoints (blank = allow all). |
| `TRUSTED_PROXYS` | *(blank)* | Comma-separated CIDR list of reverse proxies trusted for `X-Forwarded-For` / `X-Real-IP`. |

---

## Post-Install Steps

1. **HTTPS Reverse Proxy (recommended)**: Copy `deploy/nginx-samba-console.conf` to `/etc/nginx/sites-available/samba-console`, update certificate paths and allowed admin subnets, enable it, and reload Nginx.
2. **AD DC DNS Port 53 (Domain Controllers only)**: If using `SAMBA_INTERNAL`, set `DNSStubListener=no` in `/etc/systemd/resolved.conf.d/samba-ad.conf`, restart `systemd-resolved`, and point `/etc/resolv.conf` to your DC IP.
3. **First Sign-In**: Open the console URL and sign in as Unix `root` (claiming the password if you left `SAMBA_UI_ADMIN_PASSWORD` blank). On domain-joined servers and DCs, members of **Domain Admins** automatically have full console access.

---

## Manual Install From a Downloaded Archive or Clone

```bash
sudo bash deploy/install-ubuntu.sh
```

See [deploy/README.md](deploy/README.md) for full manual deployment notes.
