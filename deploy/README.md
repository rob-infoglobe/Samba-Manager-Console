# Ubuntu 24.04 / 26.04 LTS Installation Guide

## Quick Install From GitHub (Single Command)

Replace `<OWNER>/<REPO>` with your GitHub repository name:

```bash
curl -fsSL https://raw.githubusercontent.com/rob-infoglobe/Samba-Manager-Console/main/deploy/bootstrap.sh | sudo bash -s -- --repo rob-infoglobe/Samba-Manager-Console
```

Re-run the same command anytime to update—the installer is idempotent and skips unchanged steps.

Optional flags passed after `--`:
- `--ref <branch|tag|sha>` — install a specific branch, tag, or commit (defaults to `main`).
- `--non-interactive` (or `-y`) — skip config prompts and fill missing keys with defaults.
- `--force` (or `-f`) — force dependency reinstall, rebuild, and service restart.

## Manual Install (Local Clone or Export)

```bash
sudo bash deploy/install-ubuntu.sh
```

## Manual Checklist

1. **Packages**: Installed automatically when missing — `samba`, `smbclient`, `winbind`, `libnss-winbind`, `libpam-winbind`, `krb5-user`, `krb5-config`, `ldb-tools`, `acl`, `attr`, `systemd-timesyncd`, `msitools`, `dnsutils`, `iptables`, `iptables-persistent`, and Node.js 22 LTS.
2. **Free DNS port 53 (AD DC only)**: If provisioning this host as a Samba AD Domain Controller with `SAMBA_INTERNAL`, set `DNSStubListener=no` in `/etc/systemd/resolved.conf.d/samba-ad.conf`, restart `systemd-resolved`, and point `/etc/resolv.conf` to your DC IP.
3. **Configure environment**: The installer prompts for any missing values in `/etc/samba-console/samba-console.env` (`chmod 600`), including `SAMBA_MODE`, `SMB_CONF_PATH`, `PORT`, `BIND_ADDRS` (comma-separated local IPs supported), `ALLOWED_HOSTS`, `ALLOWED_API_HOSTS`, and `TRUSTED_PROXYS`.
4. **Console access group (`samba-console`)**: The installer creates the `samba-console` Unix group, always includes `root`, and prompts for any additional local Unix users allowed to sign in. In live mode, Unix accounts authenticate directly against the Linux host password database (`/etc/shadow`).
5. **Firewall stealth (optional)**: When run interactively, the installer prompts whether to add persistent `iptables`/`ip6tables` `DROP` rules (saved via `netfilter-persistent`) on the console port so non-allowed hosts receive no TCP replies during port scans.
6. **Enable HTTPS proxy**: Copy `deploy/nginx-samba-console.conf` to `/etc/nginx/sites-available/samba-console`, update certificate paths and admin subnet allowlist, enable it, and reload Nginx.
7. **Verify auto-detection**: Open the console URL and sign in as `root` or any user in the `samba-console` group—the server inspects `/etc/samba/smb.conf` with `testparm -s` automatically on boot.
8. **Enable OIDC Single Sign-On (optional)**: Follow `deploy/OIDC_SETUP.md` and run `deploy/setup-oidc.sh` to automate OIDC configuration on one or multiple app servers.
