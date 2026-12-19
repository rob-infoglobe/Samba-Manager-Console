# Ubuntu 26.04 LTS Installation Guide

## Quick Install

```bash
sudo bash deploy/install-ubuntu.sh
```

## Manual Steps

1. **Install packages**: `samba`, `smbclient`, `winbind`, `libnss-winbind`, `libpam-winbind`, `krb5-user`, `krb5-config`, `ldb-tools`, `acl`, `attr`, `systemd-timesyncd`, and Node.js 22 LTS.
2. **Free DNS port 53 (AD DC only)**: If provisioning this host as a Samba AD Domain Controller with `SAMBA_INTERNAL`, set `DNSStubListener=no` in `/etc/systemd/resolved.conf.d/samba-ad.conf`, restart `systemd-resolved`, and point `/etc/resolv.conf` to your DC IP.
3. **Configure environment**: Edit `/etc/samba-console/samba-console.env` (`chmod 600`) to confirm `SAMBA_MODE=live`, `SMB_CONF_PATH=/etc/samba/smb.conf`, and `BIND_ADDRS=127.0.0.1` (comma-separated local IPs supported).
4. **Enable HTTPS proxy**: Copy `deploy/nginx-samba-console.conf` to `/etc/nginx/sites-available/samba-console`, update certificate paths and admin subnet allowlist, enable it, and reload Nginx.
5. **Verify auto-detection**: Open the console URL and sign in as `root`—the server inspects `/etc/samba/smb.conf` with `testparm -s` automatically on boot.
