import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Express, RequestHandler, Response } from 'express';
import type {
  AuthUser,
  RadiusClientWithSecret,
  RadiusSettings,
  RadiusTestResult,
  SystemStatus,
} from '../src/types.ts';
import type { StateStore } from './store.ts';
import { createAuditEntry } from './store.ts';
import { detectPackageManager } from './printing.ts';
import { verifyPassword } from './validation.ts';
import {
  buildConfigPreview,
  buildMikrotikSnippet,
  ensureRadiusState,
  generateClientsConf,
  generateMschapModConf,
  generateNtlmAuthModConf,
  generateRadiusSecret,
  getRadiusInstallSpec,
  inspectRadiusStatus,
  isValidAdGroupName,
  isValidCertHost,
  isValidClientName,
  isValidIpOrCidr,
  isValidPurpose,
  isValidRadiusSecret,
  isValidVendor,
  maskSecret,
  mergeNtlmAuthIntoSmbConf,
  resolveRadiusPaths,
  runCommandSafe,
  stripSecretFromClient,
} from './radius.ts';

interface AuthedReq {
  auth?: AuthUser;
  body: Record<string, unknown>;
  params: Record<string, string>;
  query: Record<string, unknown>;
}

function writeFileAtomically(filePath: string, content: string, mode = 0o640): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.samba-console.tmp`;
  fs.writeFileSync(tmpPath, content, { mode });
  fs.renameSync(tmpPath, filePath);
}

async function chownToRadiusGroup(filePath: string, radiusUser: string): Promise<void> {
  await runCommandSafe('chown', [`root:${radiusUser}`, filePath], { timeoutMs: 4000 });
}

function ensureIncludeInClientsConf(clientsConfPath: string, managedFilename: string): void {
  if (!fs.existsSync(clientsConfPath)) return;
  const current = fs.readFileSync(clientsConfPath, 'utf8');
  const includeLine = `$INCLUDE clients.d/${managedFilename}`;
  if (current.includes(includeLine) || current.includes('$INCLUDE clients.d/')) return;
  const updated = `${current.trimEnd()}\n\n# Managed by Samba & AD Console\n${includeLine}\n`;
  writeFileAtomically(clientsConfPath, updated, 0o640);
}

function guessPrimaryDcIp(system: SystemStatus): string {
  return system.targetDc || '10.20.0.10';
}

export function registerRadiusRoutes(deps: {
  app: Express;
  store: StateStore;
  requireAuth: RequestHandler;
  inspectSystemStatus: () => Promise<SystemStatus>;
  getActiveSmbConf: () => string;
  applySmbConfUpdate: (newContent: string, actor: string) => Promise<{ ok: boolean; error?: string }>;
  sendError: (res: Response, err: unknown, status?: number) => void;
}): void {
  const { app, store, requireAuth, inspectSystemStatus, getActiveSmbConf, applySmbConfUpdate, sendError } = deps;

  const requireAdDc: RequestHandler = async (_req, res, next) => {
    try {
      const system = await inspectSystemStatus();
      if (system.role !== 'ad_dc') {
        res.status(403).json({
          error: 'RADIUS server management is only available on a Samba Active Directory Domain Controller.',
        });
        return;
      }
      next();
    } catch (err) {
      sendError(res, err, 500);
    }
  };

  const requireRadiusManage: RequestHandler = (req, res, next) => {
    const u = (req as unknown as AuthedReq).auth;
    if (!u) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (u.role === 'root' || u.capabilities.manageDomain || u.capabilities.editConfig) {
      next();
      return;
    }
    res.status(403).json({ error: 'You do not have permission to manage the RADIUS server.' });
  };

  // ---------------- Status & Readiness ----------------

  app.get('/api/radius/status', requireAuth, requireAdDc, async (_req, res) => {
    try {
      const system = await inspectSystemStatus();
      const report = await inspectRadiusStatus({
        store,
        system,
        rawSmbConf: getActiveSmbConf(),
      });
      res.json(report);
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/radius/packages/install', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const rState = ensureRadiusState(store, system.hostname, system.realm);

      if (system.mode === 'simulator') {
        rState.packagesInstalled = true;
        rState.serviceEnabled = true;
        store.save();
        store.appendAudit(
          createAuditEntry({
            actor: aReq.auth!.username,
            actorType: aReq.auth!.accountType,
            category: 'config',
            summary: 'Installed FreeRADIUS & winbind packages (simulator)',
            command: 'apt-get install -y --no-install-recommends freeradius freeradius-utils winbind openssl',
            mode: 'simulator',
            exitCode: 0,
            durationMs: 420,
            stdout: 'Installed freeradius, freeradius-utils, winbind, openssl.',
          })
        );
        const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
        res.json({ ok: true, report, output: 'Installed FreeRADIUS packages successfully.' });
        return;
      }

      const pm = detectPackageManager();
      const spec = getRadiusInstallSpec(pm);
      if (!spec.command) {
        res.status(400).json({
          error: 'No supported package manager (apt, dnf, yum, zypper) detected. Install freeradius, freeradius-utils, winbind, and openssl manually.',
        });
        return;
      }

      if (pm === 'apt-get') {
        await runCommandSafe('apt-get', ['update'], { timeoutMs: 120_000 });
      }
      const installRes = await runCommandSafe(spec.command, spec.args, { timeoutMs: 240_000 });
      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'config',
          summary: installRes.exitCode === 0 ? 'Installed FreeRADIUS packages' : 'Failed to install FreeRADIUS packages',
          command: `${spec.command} ${spec.args.join(' ')}`,
          mode: 'live',
          exitCode: installRes.exitCode,
          durationMs: installRes.durationMs,
          stdout: installRes.stdout.slice(-4000),
          stderr: installRes.stderr.slice(-4000),
        })
      );

      if (installRes.exitCode !== 0) {
        res.status(500).json({
          error: `Package installation failed: ${(installRes.stderr || installRes.stdout || 'unknown error').slice(0, 500)}`,
        });
        return;
      }

      const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
      res.json({ ok: true, report, output: installRes.stdout.slice(-2000) });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/radius/fix-group', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      const paths = resolveRadiusPaths();

      if (system.mode === 'simulator') {
        rState.freeradGroupMember = true;
        store.save();
        store.appendAudit(
          createAuditEntry({
            actor: aReq.auth!.username,
            actorType: aReq.auth!.accountType,
            category: 'config',
            summary: `Added ${paths.radiusUser} to winbindd_priv group (simulator)`,
            command: `usermod -aG winbindd_priv ${paths.radiusUser}`,
            mode: 'simulator',
            exitCode: 0,
            durationMs: 28,
          })
        );
        const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
        res.json({ ok: true, report });
        return;
      }

      const modRes = await runCommandSafe('usermod', ['-aG', 'winbindd_priv', paths.radiusUser], { timeoutMs: 8000 });
      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'config',
          summary:
            modRes.exitCode === 0
              ? `Added ${paths.radiusUser} to winbindd_priv group`
              : `Failed adding ${paths.radiusUser} to winbindd_priv`,
          command: `usermod -aG winbindd_priv ${paths.radiusUser}`,
          mode: 'live',
          exitCode: modRes.exitCode,
          durationMs: modRes.durationMs,
          stderr: modRes.stderr,
        })
      );
      if (modRes.exitCode !== 0) {
        res.status(500).json({ error: modRes.stderr || `Failed to add ${paths.radiusUser} to winbindd_priv.` });
        return;
      }
      const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
      res.json({ ok: true, report });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/radius/update-smb-conf', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      const rawPolicy = String(aReq.body?.ntlmAuthPolicy || rState.settings.ntlmAuthPolicy || 'mschapv2-and-ntlmv2-only');
      const policy: RadiusSettings['ntlmAuthPolicy'] =
        rawPolicy === 'yes' || rawPolicy === 'disabled' ? rawPolicy : 'mschapv2-and-ntlmv2-only';

      const currentConf = getActiveSmbConf();
      const updatedConf = mergeNtlmAuthIntoSmbConf(currentConf, policy);
      const result = await applySmbConfUpdate(updatedConf, aReq.auth!.username);
      if (!result.ok) {
        res.status(400).json({ error: result.error || 'Failed to update smb.conf.' });
        return;
      }
      rState.settings.ntlmAuthPolicy = policy;
      store.save();

      if (system.mode === 'live') {
        await runCommandSafe('systemctl', ['reload-or-restart', 'samba-ad-dc'], { timeoutMs: 15_000 });
      }

      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'config',
          summary: `Set smb.conf "ntlm auth = ${policy}" for RADIUS MS-CHAPv2`,
          command: `smb.conf [global] ntlm auth = ${policy}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: 45,
        })
      );

      const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
      res.json({ ok: true, report });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/radius/certs/generate', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      const paths = resolveRadiusPaths();

      const cn = String(aReq.body?.commonName || rState.settings.certCommonName || system.hostname).trim();
      const org = String(aReq.body?.org || rState.settings.certOrg || system.realm || 'Samba AD Domain')
        .trim()
        .replace(/[\/\\\r\n]/g, ' ');
      const validDays = Math.min(3650, Math.max(30, Number(aReq.body?.validDays || rState.settings.certValidDays || 825)));

      if (!isValidCertHost(cn)) {
        res.status(400).json({ error: 'Common Name must be a valid hostname or FQDN.' });
        return;
      }

      rState.settings.certCommonName = cn;
      rState.settings.certOrg = org;
      rState.settings.certValidDays = validDays;

      const expiresAt = new Date(Date.now() + validDays * 86_400_000).toISOString();

      if (system.mode === 'simulator') {
        rState.eapCertExists = true;
        rState.eapCertSubject = `CN=${cn}, O=${org}`;
        rState.eapCertExpiresAt = expiresAt;
        store.save();
        store.appendAudit(
          createAuditEntry({
            actor: aReq.auth!.username,
            actorType: aReq.auth!.accountType,
            category: 'config',
            summary: `Generated EAP-PEAP TLS certificate for ${cn} (simulator)`,
            command: `openssl req -x509 -newkey rsa:2048 -days ${validDays} -subj /O=${org}/CN=${cn}`,
            mode: 'simulator',
            exitCode: 0,
            durationMs: 180,
          })
        );
        const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
        res.json({ ok: true, report });
        return;
      }

      fs.mkdirSync(paths.certDir, { recursive: true, mode: 0o750 });
      const args = [
        'req',
        '-x509',
        '-nodes',
        '-newkey',
        'rsa:2048',
        '-days',
        String(validDays),
        '-keyout',
        paths.keyFile,
        '-out',
        paths.certFile,
        '-subj',
        `/O=${org}/CN=${cn}`,
        '-addext',
        `subjectAltName=DNS:${cn}`,
        '-addext',
        'extendedKeyUsage=serverAuth',
      ];
      const genRes = await runCommandSafe('openssl', args, { timeoutMs: 20_000 });
      if (genRes.exitCode !== 0) {
        res.status(500).json({ error: `OpenSSL certificate generation failed: ${genRes.stderr || 'unknown error'}` });
        return;
      }
      fs.chmodSync(paths.keyFile, 0o640);
      fs.chmodSync(paths.certFile, 0o644);
      await chownToRadiusGroup(paths.certDir, paths.radiusUser);
      await chownToRadiusGroup(paths.keyFile, paths.radiusUser);
      await chownToRadiusGroup(paths.certFile, paths.radiusUser);
      store.save();

      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'config',
          summary: `Generated EAP-PEAP TLS certificate for ${cn} (${validDays} days)`,
          command: `openssl req -x509 -newkey rsa:2048 -days ${validDays} -out ${paths.certFile}`,
          mode: 'live',
          exitCode: 0,
          durationMs: genRes.durationMs,
        })
      );

      const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
      res.json({ ok: true, report });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- Settings ----------------

  app.put('/api/radius/settings', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      const b = aReq.body || {};

      const authPort = Number(b.authPort ?? rState.settings.authPort);
      const acctPort = Number(b.acctPort ?? rState.settings.acctPort);
      if (!Number.isInteger(authPort) || authPort < 1 || authPort > 65535) {
        res.status(400).json({ error: 'Authentication port must be between 1 and 65535.' });
        return;
      }
      if (!Number.isInteger(acctPort) || acctPort < 1 || acctPort > 65535) {
        res.status(400).json({ error: 'Accounting port must be between 1 and 65535.' });
        return;
      }

      const listenAddress = String(b.listenAddress ?? rState.settings.listenAddress).trim() || '*';
      if (listenAddress !== '*' && !isValidIpOrCidr(listenAddress)) {
        res.status(400).json({ error: 'Listen address must be * or a valid IPv4/IPv6 address.' });
        return;
      }

      const allowedAdGroup = String(b.allowedAdGroup ?? rState.settings.allowedAdGroup).trim();
      if (!isValidAdGroupName(allowedAdGroup)) {
        res.status(400).json({ error: 'Invalid AD group name.' });
        return;
      }

      const replyFilterId = String(b.replyFilterId ?? rState.settings.replyFilterId)
        .trim()
        .replace(/[\r\n"'\\]/g, '')
        .slice(0, 64);

      const rawPolicy = String(b.ntlmAuthPolicy ?? rState.settings.ntlmAuthPolicy);
      const ntlmAuthPolicy: RadiusSettings['ntlmAuthPolicy'] =
        rawPolicy === 'yes' || rawPolicy === 'disabled' ? rawPolicy : 'mschapv2-and-ntlmv2-only';

      const certCommonName = String(b.certCommonName ?? rState.settings.certCommonName).trim();
      if (certCommonName && !isValidCertHost(certCommonName)) {
        res.status(400).json({ error: 'Certificate Common Name must be a valid hostname or FQDN.' });
        return;
      }

      const certValidDays = Math.min(3650, Math.max(30, Number(b.certValidDays ?? rState.settings.certValidDays)));
      const defaultSessionTimeout = Math.min(
        604800,
        Math.max(0, Number(b.defaultSessionTimeout ?? rState.settings.defaultSessionTimeout))
      );

      rState.settings = {
        authPort,
        acctPort,
        listenAddress,
        enableMschapv2: Boolean(b.enableMschapv2 ?? rState.settings.enableMschapv2),
        enablePap: Boolean(b.enablePap ?? rState.settings.enablePap),
        enableEapPeap: Boolean(b.enableEapPeap ?? rState.settings.enableEapPeap),
        enableAccounting: Boolean(b.enableAccounting ?? rState.settings.enableAccounting),
        allowedAdGroup,
        replyFilterId,
        ntlmAuthPolicy,
        certCommonName: certCommonName || rState.settings.certCommonName,
        certOrg: String(b.certOrg ?? rState.settings.certOrg).trim().slice(0, 80) || rState.settings.certOrg,
        certValidDays,
        defaultSessionTimeout,
      };
      store.save();

      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'config',
          summary: 'Updated FreeRADIUS authentication settings',
          command: 'radius settings update',
          mode: system.mode,
          exitCode: 0,
          durationMs: 10,
          stdout: `authPort=${authPort}, acctPort=${acctPort}, group=${allowedAdGroup || '(all domain users)'}`,
        })
      );

      res.json({ ok: true, settings: rState.settings });
    } catch (err) {
      sendError(res, err, 400);
    }
  });

  // ---------------- RADIUS Clients (MikroTik & Other NAS) ----------------

  app.get('/api/radius/clients', requireAuth, requireAdDc, async (_req, res) => {
    try {
      const system = await inspectSystemStatus();
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      res.json({ clients: rState.clients.map(stripSecretFromClient) });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/radius/clients/generate-secret', requireAuth, requireAdDc, requireRadiusManage, (_req, res) => {
    res.json({ secret: generateRadiusSecret(32) });
  });

  app.post('/api/radius/clients', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      const b = aReq.body || {};

      const name = String(b.name || '').trim();
      const shortName = String(b.shortName || name).trim();
      const ipaddr = String(b.ipaddr || '').trim();
      const vendor = String(b.vendor || 'mikrotik').trim().toLowerCase();
      const purpose = String(b.purpose || 'both').trim().toLowerCase();
      const providedSecret = String(b.secret || '').trim();
      const secret = providedSecret || generateRadiusSecret(32);

      if (!isValidClientName(name)) {
        res.status(400).json({ error: 'Client name must start with a letter/number and contain only letters, digits, ., _, or -.' });
        return;
      }
      if (!isValidClientName(shortName)) {
        res.status(400).json({ error: 'Short name must contain only letters, digits, ., _, or -.' });
        return;
      }
      if (!isValidIpOrCidr(ipaddr)) {
        res.status(400).json({ error: 'Enter a valid IPv4/IPv6 address or CIDR subnet (e.g. 10.20.0.1 or 10.20.0.0/24).' });
        return;
      }
      if (!isValidVendor(vendor)) {
        res.status(400).json({ error: 'Invalid vendor profile.' });
        return;
      }
      if (!isValidPurpose(purpose)) {
        res.status(400).json({ error: 'Invalid purpose.' });
        return;
      }
      if (!isValidRadiusSecret(secret)) {
        res.status(400).json({ error: 'Shared secret must be 12–128 characters with no quotes, backslashes, or newlines.' });
        return;
      }
      if (rState.clients.some((c) => c.name.toLowerCase() === name.toLowerCase())) {
        res.status(409).json({ error: `A RADIUS client named "${name}" already exists.` });
        return;
      }

      const now = new Date().toISOString();
      const client: RadiusClientWithSecret = {
        id: `client-${crypto.randomBytes(6).toString('hex')}`,
        name,
        shortName,
        ipaddr,
        secret,
        secretMasked: maskSecret(secret),
        hasSecret: true,
        vendor,
        purpose,
        requireMessageAuthenticator: b.requireMessageAuthenticator !== false,
        limitProxyState: b.limitProxyState !== false,
        enabled: b.enabled !== false,
        notes: String(b.notes || '').trim().slice(0, 200),
        createdAt: now,
        updatedAt: now,
      };
      rState.clients.push(client);
      store.save();

      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'config',
          summary: `Added ${vendor} RADIUS client ${name} (${ipaddr})`,
          command: `radius client add ${name} --ip ${ipaddr} --vendor ${vendor}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: 12,
        })
      );

      res.status(201).json({ client: stripSecretFromClient(client) });
    } catch (err) {
      sendError(res, err, 400);
    }
  });

  app.put('/api/radius/clients/:id', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      const existing = rState.clients.find((c) => c.id === aReq.params.id);
      if (!existing) {
        res.status(404).json({ error: 'RADIUS client not found.' });
        return;
      }
      const b = aReq.body || {};

      const name = String(b.name ?? existing.name).trim();
      const shortName = String(b.shortName ?? existing.shortName).trim();
      const ipaddr = String(b.ipaddr ?? existing.ipaddr).trim();
      const vendor = String(b.vendor ?? existing.vendor).trim().toLowerCase();
      const purpose = String(b.purpose ?? existing.purpose).trim().toLowerCase();
      const newSecret = typeof b.secret === 'string' && b.secret.trim() ? b.secret.trim() : existing.secret;

      if (!isValidClientName(name) || !isValidClientName(shortName)) {
        res.status(400).json({ error: 'Invalid client name or short name.' });
        return;
      }
      if (!isValidIpOrCidr(ipaddr)) {
        res.status(400).json({ error: 'Invalid IP address or CIDR.' });
        return;
      }
      if (!isValidVendor(vendor) || !isValidPurpose(purpose)) {
        res.status(400).json({ error: 'Invalid vendor or purpose.' });
        return;
      }
      if (!isValidRadiusSecret(newSecret)) {
        res.status(400).json({ error: 'Shared secret must be 12–128 characters with no quotes, backslashes, or newlines.' });
        return;
      }
      if (rState.clients.some((c) => c.id !== existing.id && c.name.toLowerCase() === name.toLowerCase())) {
        res.status(409).json({ error: `A RADIUS client named "${name}" already exists.` });
        return;
      }

      existing.name = name;
      existing.shortName = shortName;
      existing.ipaddr = ipaddr;
      existing.secret = newSecret;
      existing.secretMasked = maskSecret(newSecret);
      existing.hasSecret = Boolean(newSecret);
      existing.vendor = vendor;
      existing.purpose = purpose;
      existing.requireMessageAuthenticator = Boolean(b.requireMessageAuthenticator ?? existing.requireMessageAuthenticator);
      existing.limitProxyState = Boolean(b.limitProxyState ?? existing.limitProxyState);
      existing.enabled = Boolean(b.enabled ?? existing.enabled);
      existing.notes = String(b.notes ?? existing.notes).trim().slice(0, 200);
      existing.updatedAt = new Date().toISOString();
      store.save();

      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'config',
          summary: `Updated RADIUS client ${existing.name} (${existing.ipaddr})`,
          command: `radius client update ${existing.name}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: 10,
        })
      );

      res.json({ client: stripSecretFromClient(existing) });
    } catch (err) {
      sendError(res, err, 400);
    }
  });

  app.delete('/api/radius/clients/:id', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      const idx = rState.clients.findIndex((c) => c.id === aReq.params.id);
      if (idx < 0) {
        res.status(404).json({ error: 'RADIUS client not found.' });
        return;
      }
      const [removed] = rState.clients.splice(idx, 1);
      store.save();

      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'config',
          summary: `Removed RADIUS client ${removed.name}`,
          command: `radius client delete ${removed.name}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: 8,
        })
      );

      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/radius/clients/:id/mikrotik', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      const client = rState.clients.find((c) => c.id === aReq.params.id);
      if (!client) {
        res.status(404).json({ error: 'RADIUS client not found.' });
        return;
      }
      const dcIpRaw = String(aReq.body?.dcIp || guessPrimaryDcIp(system)).trim();
      const dcIp = isValidIpOrCidr(dcIpRaw) && !dcIpRaw.includes('/') ? dcIpRaw : guessPrimaryDcIp(system);
      const includeSecret = Boolean(aReq.body?.includeSecret);

      const snippet = buildMikrotikSnippet({
        dcIp,
        secret: includeSecret ? client.secret : '<YOUR_SHARED_SECRET>',
        authPort: rState.settings.authPort,
        acctPort: rState.settings.acctPort,
        purpose: client.purpose,
        clientName: client.name,
      });

      if (includeSecret) {
        store.appendAudit(
          createAuditEntry({
            actor: aReq.auth!.username,
            actorType: aReq.auth!.accountType,
            category: 'auth',
            summary: `Viewed RouterOS snippet with secret for RADIUS client ${client.name}`,
            command: `radius client export ${client.name}`,
            mode: system.mode,
            exitCode: 0,
            durationMs: 5,
          })
        );
      }

      res.json({ snippet, dcIp, secretIncluded: includeSecret });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- Config Preview, Apply, Validate & Service Control ----------------

  app.get('/api/radius/config/preview', requireAuth, requireAdDc, async (_req, res) => {
    try {
      const system = await inspectSystemStatus();
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      res.json(buildConfigPreview(system.workgroup, rState.settings, rState.clients));
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/radius/config/apply', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      const paths = resolveRadiusPaths();

      if (system.mode === 'simulator') {
        rState.configApplied = true;
        rState.configValid = true;
        rState.configLastCheckedAt = new Date().toISOString();
        rState.configValidationOutput = `Configuration appears to be OK\n(${rState.clients.filter((c) => c.enabled).length} enabled client(s) loaded from ${paths.managedClientsFile})`;
        if (rState.packagesInstalled) {
          rState.serviceActive = true;
          rState.serviceEnabled = true;
        }
        store.save();
        store.appendAudit(
          createAuditEntry({
            actor: aReq.auth!.username,
            actorType: aReq.auth!.accountType,
            category: 'config',
            summary: 'Applied and validated FreeRADIUS configuration (simulator)',
            command: `${paths.binary} -CX`,
            mode: 'simulator',
            exitCode: 0,
            durationMs: 140,
            stdout: rState.configValidationOutput,
          })
        );
        const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
        res.json({ ok: true, valid: true, output: rState.configValidationOutput, report });
        return;
      }

      if (!fs.existsSync(paths.baseDir)) {
        res.status(400).json({ error: `FreeRADIUS directory ${paths.baseDir} not found. Install packages first.` });
        return;
      }

      fs.mkdirSync(paths.clientsDir, { recursive: true, mode: 0o750 });
      await chownToRadiusGroup(paths.clientsDir, paths.radiusUser);

      // Write managed clients file (chmod 640, root:freerad)
      const clientsContent = generateClientsConf(rState.clients, false);
      writeFileAtomically(paths.managedClientsFile, clientsContent, 0o640);
      await chownToRadiusGroup(paths.managedClientsFile, paths.radiusUser);
      ensureIncludeInClientsConf(paths.clientsConf, 'samba-console.conf');

      // Write MS-CHAPv2 module pointing at Samba ntlm_auth
      if (rState.settings.enableMschapv2) {
        const mschapContent = generateMschapModConf(system.workgroup, rState.settings);
        writeFileAtomically(paths.mschapMod, mschapContent, 0o640);
        await chownToRadiusGroup(paths.mschapMod, paths.radiusUser);
        if (!fs.existsSync(paths.mschapEnabled)) {
          fs.symlinkSync(paths.mschapMod, paths.mschapEnabled);
        }
      }

      // Optional PAP via ntlm_auth module
      if (rState.settings.enablePap) {
        const ntlmContent = generateNtlmAuthModConf(system.workgroup, rState.settings);
        writeFileAtomically(paths.ntlmAuthMod, ntlmContent, 0o640);
        await chownToRadiusGroup(paths.ntlmAuthMod, paths.radiusUser);
        if (!fs.existsSync(paths.ntlmAuthEnabled)) {
          fs.symlinkSync(paths.ntlmAuthMod, paths.ntlmAuthEnabled);
        }
      }

      // Validate syntax before restarting
      const checkRes = await runCommandSafe(paths.binary, ['-CX'], { timeoutMs: 20_000 });
      const combinedOut = `${checkRes.stdout}\n${checkRes.stderr}`.trim().slice(-4000);
      const valid = checkRes.exitCode === 0;
      rState.configValid = valid;
      rState.configLastCheckedAt = new Date().toISOString();
      rState.configValidationOutput = combinedOut;
      store.save();

      if (valid) {
        await runCommandSafe('systemctl', ['enable', '--now', paths.serviceName], { timeoutMs: 15_000 });
        await runCommandSafe('systemctl', ['restart', paths.serviceName], { timeoutMs: 15_000 });
      }

      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'config',
          summary: valid
            ? 'Applied, validated, and restarted FreeRADIUS'
            : 'FreeRADIUS config validation failed',
          command: `${paths.binary} -CX && systemctl restart ${paths.serviceName}`,
          mode: 'live',
          exitCode: checkRes.exitCode,
          durationMs: checkRes.durationMs,
          stdout: valid ? combinedOut : '',
          stderr: valid ? '' : combinedOut,
        })
      );

      const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
      res.status(valid ? 200 : 400).json({ ok: valid, valid, output: combinedOut, report });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/radius/service/:action', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const action = String(aReq.params.action || '').toLowerCase();
      if (action !== 'start' && action !== 'stop' && action !== 'restart' && action !== 'validate') {
        res.status(400).json({ error: 'Invalid service action.' });
        return;
      }
      const rState = ensureRadiusState(store, system.hostname, system.realm);
      const paths = resolveRadiusPaths();

      if (system.mode === 'simulator') {
        if (action === 'start' || action === 'restart') {
          rState.serviceActive = true;
          rState.serviceEnabled = true;
        } else if (action === 'stop') {
          rState.serviceActive = false;
        } else {
          rState.configValid = true;
          rState.configLastCheckedAt = new Date().toISOString();
          rState.configValidationOutput = 'Configuration appears to be OK';
        }
        store.save();
        const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
        res.json({ ok: true, report, output: `Simulated ${action} completed.` });
        return;
      }

      if (action === 'validate') {
        const checkRes = await runCommandSafe(paths.binary, ['-CX'], { timeoutMs: 20_000 });
        const out = `${checkRes.stdout}\n${checkRes.stderr}`.trim().slice(-4000);
        rState.configValid = checkRes.exitCode === 0;
        rState.configLastCheckedAt = new Date().toISOString();
        rState.configValidationOutput = out;
        store.save();
        const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
        res.status(checkRes.exitCode === 0 ? 200 : 400).json({ ok: checkRes.exitCode === 0, report, output: out });
        return;
      }

      const svcRes = await runCommandSafe('systemctl', [action, paths.serviceName], { timeoutMs: 20_000 });
      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'system',
          summary: `${action.charAt(0).toUpperCase() + action.slice(1)} FreeRADIUS service`,
          command: `systemctl ${action} ${paths.serviceName}`,
          mode: 'live',
          exitCode: svcRes.exitCode,
          durationMs: svcRes.durationMs,
          stderr: svcRes.stderr,
        })
      );
      if (svcRes.exitCode !== 0) {
        res.status(500).json({ error: svcRes.stderr || `Failed to ${action} ${paths.serviceName}.` });
        return;
      }
      const report = await inspectRadiusStatus({ store, system, rawSmbConf: getActiveSmbConf() });
      res.json({ ok: true, report, output: `${paths.serviceName} ${action} succeeded.` });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- Test Authentication (Samba AD / ntlm_auth) ----------------

  app.post('/api/radius/test-auth', requireAuth, requireAdDc, requireRadiusManage, async (req, res) => {
    const started = Date.now();
    try {
      const system = await inspectSystemStatus();
      const aReq = req as unknown as AuthedReq;
      const username = String(aReq.body?.username || '').trim();
      const password = String(aReq.body?.password || '');
      const method: 'mschapv2' | 'pap' = aReq.body?.method === 'pap' ? 'pap' : 'mschapv2';

      if (!username || /[\s\r\n\0"'\\]/.test(username) || username.length > 80) {
        res.status(400).json({ error: 'Enter a valid AD sAMAccountName (no spaces or special characters).' });
        return;
      }
      if (!password || /[\r\n\0]/.test(password)) {
        res.status(400).json({ error: 'Enter a password to test.' });
        return;
      }

      const rState = ensureRadiusState(store, system.hostname, system.realm);

      if (system.mode === 'simulator') {
        const adUser = store.get().adUsers.find((u) => u.samAccountName.toLowerCase() === username.toLowerCase());
        const storedPass = store.get().adUserPasswords[username.toLowerCase()];
        const groupRequired = rState.settings.allowedAdGroup.trim().toLowerCase();
        const inGroup =
          !groupRequired ||
          Boolean(adUser?.memberOf.some((g) => g.toLowerCase() === groupRequired));

        let result: RadiusTestResult;
        if (!adUser) {
          result = {
            ok: false,
            verdict: 'reject',
            method,
            username,
            durationMs: Date.now() - started,
            command: `ntlm_auth --domain=${system.workgroup} --username=${username}`,
            summary: `Access-Reject: Active Directory account "${username}" not found.`,
            output: 'NT_STATUS_NO_SUCH_USER: The specified account does not exist.',
          };
        } else if (!storedPass || !verifyPassword(password, storedPass)) {
          result = {
            ok: false,
            verdict: 'reject',
            method,
            username,
            durationMs: Date.now() - started,
            command: `ntlm_auth --domain=${system.workgroup} --username=${username}`,
            summary: `Access-Reject: Invalid password for "${username}".`,
            output: 'NT_STATUS_LOGON_FAILURE: The attempted logon is invalid.',
          };
        } else if (!adUser.enabled || adUser.lockedOut) {
          result = {
            ok: false,
            verdict: 'reject',
            method,
            username,
            durationMs: Date.now() - started,
            command: `ntlm_auth --domain=${system.workgroup} --username=${username}`,
            summary: `Access-Reject: Account "${username}" is ${adUser.lockedOut ? 'locked out' : 'disabled'}.`,
            output: adUser.lockedOut ? 'NT_STATUS_ACCOUNT_LOCKED_OUT' : 'NT_STATUS_ACCOUNT_DISABLED',
          };
        } else if (!inGroup) {
          result = {
            ok: false,
            verdict: 'reject',
            method,
            username,
            durationMs: Date.now() - started,
            command: `ntlm_auth --domain=${system.workgroup} --require-membership-of=${rState.settings.allowedAdGroup}`,
            summary: `Access-Reject: "${username}" is not a member of "${rState.settings.allowedAdGroup}".`,
            output: 'NT_STATUS_ACCESS_DENIED: Group membership check failed.',
          };
        } else {
          result = {
            ok: true,
            verdict: 'accept',
            method,
            username,
            durationMs: Date.now() - started,
            command: `ntlm_auth --domain=${system.workgroup} --username=${username}`,
            summary: `Access-Accept: ${username} authenticated against ${system.workgroup} via ${method.toUpperCase()}.`,
            output: `NT_STATUS_OK: The operation completed successfully. (0x0)${rState.settings.replyFilterId ? `\nFilter-Id = "${rState.settings.replyFilterId}"` : ''}`,
          };
        }
        store.appendAudit(
          createAuditEntry({
            actor: aReq.auth!.username,
            actorType: aReq.auth!.accountType,
            category: 'auth',
            summary: `Tested RADIUS auth (${method}) for ${username}: ${result.verdict.toUpperCase()}`,
            command: result.command,
            mode: 'simulator',
            exitCode: result.ok ? 0 : 1,
            durationMs: result.durationMs,
          })
        );
        res.json(result);
        return;
      }

      // Live host: pass password strictly over stdin via squid-2.5-basic helper protocol (never in argv!)
      const ntlmArgs = [
        '--helper-protocol=squid-2.5-basic',
        `--domain=${system.workgroup}`,
      ];
      if (rState.settings.allowedAdGroup.trim()) {
        ntlmArgs.push(`--require-membership-of=${system.workgroup}\\${rState.settings.allowedAdGroup.trim()}`);
      }
      const cmdRes = await runCommandSafe('/usr/bin/ntlm_auth', ntlmArgs, {
        timeoutMs: 12_000,
        input: `${username} ${password}\n`,
      });
      const out = `${cmdRes.stdout}\n${cmdRes.stderr}`.trim();
      const accepted = cmdRes.exitCode === 0 && /^OK\b/m.test(cmdRes.stdout.trim());

      const result: RadiusTestResult = {
        ok: accepted,
        verdict: cmdRes.exitCode === 127 ? 'error' : accepted ? 'accept' : 'reject',
        method,
        username,
        durationMs: cmdRes.durationMs,
        command: `ntlm_auth --domain=${system.workgroup}${rState.settings.allowedAdGroup ? ` --require-membership-of=${system.workgroup}\\${rState.settings.allowedAdGroup}` : ''}`,
        summary: accepted
          ? `Access-Accept: ${username} authenticated against ${system.workgroup}.`
          : cmdRes.exitCode === 127
            ? 'ntlm_auth binary not found — install winbind package first.'
            : `Access-Reject: Authentication failed for ${username}.`,
        output: out || (accepted ? 'OK' : 'ERR'),
      };

      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'auth',
          summary: `Tested RADIUS auth (${method}) for ${username}: ${result.verdict.toUpperCase()}`,
          command: result.command,
          mode: 'live',
          exitCode: accepted ? 0 : 1,
          durationMs: cmdRes.durationMs,
        })
      );

      res.json(result);
    } catch (err) {
      sendError(res, err, 500);
    }
  });
}
