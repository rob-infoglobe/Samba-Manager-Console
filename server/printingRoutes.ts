import express, { type Express, type RequestHandler, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AuthUser,
  CapabilitySet,
  PrintReadinessCheck,
  PrintReadinessReport,
  SystemStatus,
  WindowsPrintDriver,
} from '../src/types.ts';
import type { StateStore } from './store.ts';
import { createAuditEntry } from './store.ts';
import { clearBinaryProbeCache } from './cli.ts';
import type { DnsToolCredentials } from './dns.ts';
import {
  buildDeviceUri,
  buildRecommendedPrintingSnippet,
  DEFAULT_PRINT_DOLLAR_PATH,
  DEFAULT_SPOOL_PATH,
  deleteStagedDriverPackage,
  detectLiveCupsStatus,
  detectPackageManager,
  ensureSimPrintingState,
  expandCidr24OrSmaller,
  getCupsInstallSpec,
  inspectSmbConfPrinting,
  isValidAdPrincipal,
  isValidDeviceUri,
  isValidDriverName,
  isValidJobId,
  isValidPrinterHost,
  isValidQueueName,
  isValidStagedId,
  listStagedDriverPackages,
  mergePrintingStanzasIntoSmbConf,
  parseLpqJobs,
  parseLpstatPrinters,
  parsePrintOperatorRights,
  parseRpcEnumDrivers,
  parseRpcEnumPrinters,
  parseWindowsInfFile,
  probeTcpPrinterHost,
  runPrintBinary,
  runWithTempAuthFile,
  saveStagedDriverPackageMeta,
  scanSubnetForPrinters,
  stageDriverPackageFromFiles,
} from './printing.ts';

interface AuthedReq {
  auth?: AuthUser;
  body: Record<string, unknown>;
  params: Record<string, string>;
  query: Record<string, unknown>;
}

export function registerPrintingRoutes(deps: {
  app: Express;
  store: StateStore;
  requireAuth: RequestHandler;
  requireCapability: (cap: keyof CapabilitySet) => RequestHandler;
  inspectSystemStatus: () => Promise<SystemStatus>;
  getActiveSmbConf: () => string;
  getDnsCredentialsFromRequest: (req: unknown, system: SystemStatus) => DnsToolCredentials | null;
  applySmbConfUpdate: (newContent: string, actor: string) => Promise<{ ok: boolean; error?: string }>;
  sendError: (res: Response, err: unknown, status?: number) => void;
}): void {
  const {
    app,
    store,
    requireAuth,
    requireCapability,
    inspectSystemStatus,
    getActiveSmbConf,
    getDnsCredentialsFromRequest,
    applySmbConfUpdate,
    sendError,
  } = deps;

  // Backward-compatible printing permission check (root, managePrinters, editConfig, or manageDomain)
  const requirePrintManage: RequestHandler = (req, res, next) => {
    const aReq = req as unknown as AuthedReq;
    const u = aReq.auth;
    if (!u) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    const allowed =
      u.role === 'root' ||
      u.capabilities.managePrinters === true ||
      (u.capabilities.managePrinters === undefined &&
        (u.capabilities.editConfig || u.capabilities.manageDomain));
    if (!allowed) {
      res.status(403).json({ error: 'You do not have permission to manage printers and print drivers.' });
      return;
    }
    next();
  };

  // ---------------- Readiness & CUPS Setup ----------------

  app.get('/api/printing/readiness', requireAuth, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const rawConf = getActiveSmbConf();
      const confInfo = inspectSmbConfPrinting(rawConf);
      const snippet = buildRecommendedPrintingSnippet(confInfo.printDollarPath, confInfo.spoolPath);

      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        const checks: PrintReadinessCheck[] = [
          {
            id: 'cups-installed',
            label: 'CUPS packages installed',
            status: sim.cupsInstalled ? 'ok' : 'error',
            detail: sim.cupsInstalled ? 'CUPS spooler utilities are installed.' : 'CUPS is not installed yet.',
            fixHint: sim.cupsInstalled ? undefined : 'Click "Install CUPS" below to install and start the spooler.',
          },
          {
            id: 'cups-running',
            label: 'CUPS daemon running',
            status: sim.cupsRunning ? 'ok' : sim.cupsInstalled ? 'warning' : 'error',
            detail: sim.cupsRunning ? 'cups.service is active and enabled on boot.' : 'cups.service is stopped.',
          },
          {
            id: 'smb-global',
            label: 'Samba CUPS spooler configured',
            status: confInfo.printingMode?.toLowerCase() === 'cups' ? 'ok' : 'warning',
            detail: confInfo.printingMode ? `printing = ${confInfo.printingMode}` : 'Not yet set to printing = cups in [global].',
          },
          {
            id: 'smb-shares',
            label: '[printers] and [print$] shares',
            status: confInfo.hasPrintersSection && confInfo.hasPrintDollarSection ? 'ok' : 'warning',
            detail: `[printers]: ${confInfo.hasPrintersSection ? 'present' : 'missing'} · [print$]: ${confInfo.hasPrintDollarSection ? 'present' : 'missing'}`,
          },
          {
            id: 'dirs',
            label: 'Spool & x64 driver folders',
            status: sim.directoriesReady ? 'ok' : 'warning',
            detail: sim.directoriesReady
              ? `${confInfo.spoolPath} and ${confInfo.printDollarPath}/x64/{3,4} are ready.`
              : 'Initialize spool and [print$] architecture directories.',
          },
          {
            id: 'privileges',
            label: 'SePrintOperatorPrivilege assigned',
            status: sim.privileges.length > 0 ? 'ok' : 'warning',
            detail: sim.privileges.length > 0 ? sim.privileges.join(', ') : 'No accounts assigned yet.',
          },
        ];

        const report: PrintReadinessReport = {
          mode: system.mode,
          role: system.role,
          serverHostname: system.hostname,
          realm: system.realm,
          cups: {
            installed: sim.cupsInstalled,
            running: sim.cupsRunning,
            enabled: sim.cupsEnabled,
            packageManager: 'apt-get',
            missingPackages: sim.cupsInstalled ? [] : ['cups', 'cups-client', 'cups-bsd'],
            installCommand: 'apt-get update && apt-get install -y cups cups-client cups-bsd',
            canAutoInstall: true,
          },
          sambaPrintingMode: confInfo.printingMode,
          hasPrintersSection: confInfo.hasPrintersSection,
          hasPrintDollarSection: confInfo.hasPrintDollarSection,
          printDollarPath: confInfo.printDollarPath,
          spoolPath: confInfo.spoolPath,
          directoriesReady: sim.directoriesReady,
          privileges: sim.privileges.map((a) => ({ account: a, privilege: 'SePrintOperatorPrivilege' })),
          checks,
          recommendedSmbConfSnippet: snippet,
        };
        res.json(report);
        return;
      }

      const cups = await detectLiveCupsStatus();
      const x64v3 = path.join(confInfo.printDollarPath, 'x64', '3');
      const x64v4 = path.join(confInfo.printDollarPath, 'x64', '4');
      const dirsReady = fs.existsSync(confInfo.spoolPath) && fs.existsSync(x64v3) && fs.existsSync(x64v4);

      const creds = getDnsCredentialsFromRequest(req, system);
      const privRes = await runWithTempAuthFile(
        'net',
        ['rpc', 'rights', 'list', 'accounts', 'SePrintOperatorPrivilege', '-S', 'localhost'],
        creds,
        { useKerberosFallback: true, timeoutMs: 8000 }
      );
      const privAccounts = privRes.exitCode === 0 ? parsePrintOperatorRights(privRes.stdout) : [];

      const checks: PrintReadinessCheck[] = [
        {
          id: 'cups-installed',
          label: 'CUPS packages installed',
          status: cups.installed ? 'ok' : 'error',
          detail: cups.installed ? 'CUPS CLI binaries (lpadmin, lpstat) detected.' : `Missing packages: ${cups.missingPackages.join(', ')}`,
          fixHint: cups.installed ? undefined : cups.canAutoInstall ? 'Use Install CUPS below.' : cups.installCommand,
        },
        {
          id: 'cups-running',
          label: 'CUPS daemon running',
          status: cups.running ? 'ok' : cups.installed ? 'warning' : 'error',
          detail: cups.running ? 'cups.service is active.' : 'cups.service is not active.',
        },
        {
          id: 'smb-global',
          label: 'Samba CUPS spooler configured',
          status: confInfo.printingMode?.toLowerCase() === 'cups' ? 'ok' : 'warning',
          detail: confInfo.printingMode ? `printing = ${confInfo.printingMode}` : 'Set printing = cups in [global].',
        },
        {
          id: 'smb-shares',
          label: '[printers] and [print$] shares',
          status: confInfo.hasPrintersSection && confInfo.hasPrintDollarSection ? 'ok' : 'warning',
          detail: `[printers]: ${confInfo.hasPrintersSection ? 'present' : 'missing'} · [print$]: ${confInfo.hasPrintDollarSection ? 'present' : 'missing'}`,
        },
        {
          id: 'dirs',
          label: 'Spool & x64 driver folders',
          status: dirsReady ? 'ok' : 'warning',
          detail: dirsReady
            ? `${confInfo.spoolPath} and ${confInfo.printDollarPath}/x64/{3,4} exist.`
            : 'Required directories missing under spool or [print$].',
        },
        {
          id: 'privileges',
          label: 'SePrintOperatorPrivilege assigned',
          status: privAccounts.length > 0 ? 'ok' : 'warning',
          detail: privAccounts.length > 0 ? privAccounts.join(', ') : 'No accounts reported (grant Domain Admins to upload drivers).',
        },
      ];

      res.json({
        mode: system.mode,
        role: system.role,
        serverHostname: system.hostname,
        realm: system.realm,
        cups,
        sambaPrintingMode: confInfo.printingMode,
        hasPrintersSection: confInfo.hasPrintersSection,
        hasPrintDollarSection: confInfo.hasPrintDollarSection,
        printDollarPath: confInfo.printDollarPath,
        spoolPath: confInfo.spoolPath,
        directoriesReady: dirsReady,
        privileges: privAccounts.map((a) => ({ account: a, privilege: 'SePrintOperatorPrivilege' })),
        checks,
        recommendedSmbConfSnippet: snippet,
      } satisfies PrintReadinessReport);
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/printing/cups/install', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const rawConf = getActiveSmbConf();
      const confInfo = inspectSmbConfPrinting(rawConf);

      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        sim.cupsInstalled = true;
        sim.cupsRunning = true;
        sim.cupsEnabled = true;
        sim.directoriesReady = true;
        store.save();
        store.appendAudit(
          createAuditEntry({
            actor: aReq.auth!.username,
            actorType: aReq.auth!.accountType,
            category: 'config',
            summary: 'Installed and enabled CUPS print server',
            command: 'apt-get update && apt-get install -y cups cups-client cups-bsd && systemctl enable --now cups',
            mode: system.mode,
            exitCode: 0,
            durationMs: 420,
            stdout: 'CUPS packages installed, cups.service enabled and active, spool and [print$]/x64/{3,4} directories initialized.',
          })
        );
        res.json({
          ok: true,
          command: 'apt-get update && apt-get install -y cups cups-client cups-bsd && systemctl enable --now cups',
          output: [
            'Checking host package manager... detected apt-get',
            'Installing packages: cups, cups-client, cups-bsd',
            'Enabling and starting cups.service... active',
            `Initialized ${confInfo.spoolPath} (mode 1777) and ${confInfo.printDollarPath}/x64/{3,4}`,
            'CUPS is ready for Samba Point-and-Print queues.',
          ].join('\n'),
        });
        return;
      }

      const pm = detectPackageManager();
      const spec = getCupsInstallSpec(pm);
      if (pm === 'unknown' || (typeof process.getuid === 'function' && process.getuid() !== 0)) {
        res.status(403).json({
          error: 'Automatic CUPS installation requires root privileges and a supported package manager (apt-get, dnf, yum, or zypper). Run the command manually on the server.',
          command: spec.installCommand,
        });
        return;
      }

      const outputs: string[] = [];
      if (pm === 'apt-get') {
        const upd = await runPrintBinary('apt-get', ['update'], 120_000, { DEBIAN_FRONTEND: 'noninteractive' });
        outputs.push(`$ ${upd.command}\n${upd.stdout || upd.stderr}`.trim());
        if (upd.exitCode !== 0) {
          res.status(502).json({ error: upd.stderr || 'apt-get update failed.', output: outputs.join('\n\n') });
          return;
        }
      }
      const inst = await runPrintBinary(pm, spec.args, 180_000, { DEBIAN_FRONTEND: 'noninteractive' });
      outputs.push(`$ ${inst.command}\n${inst.stdout || inst.stderr}`.trim());
      if (inst.exitCode !== 0) {
        res.status(502).json({ error: inst.stderr || 'CUPS package installation failed.', output: outputs.join('\n\n') });
        return;
      }

      const svc = await runPrintBinary('systemctl', ['enable', '--now', 'cups'], 20_000);
      outputs.push(`$ ${svc.command}\n${svc.stdout || svc.stderr || 'Enabled and started cups.service.'}`.trim());
      clearBinaryProbeCache();

      // Ensure spool and driver dirs
      const dirsToCreate = [
        { p: confInfo.spoolPath, mode: 0o1777 },
        { p: path.join(confInfo.printDollarPath, 'x64', '3'), mode: 0o775 },
        { p: path.join(confInfo.printDollarPath, 'x64', '4'), mode: 0o775 },
        { p: path.join(confInfo.printDollarPath, 'W32X86', '3'), mode: 0o775 },
      ];
      for (const d of dirsToCreate) {
        fs.mkdirSync(d.p, { recursive: true });
        try {
          fs.chmodSync(d.p, d.mode);
        } catch {
          // ignore if filesystem disallows chmod
        }
      }
      outputs.push(`Initialized spool (${confInfo.spoolPath}) and [print$] architecture directories.`);

      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'config',
          summary: 'Installed CUPS and initialized print server directories',
          command: `${spec.installCommand} && systemctl enable --now cups`,
          mode: system.mode,
          exitCode: 0,
          durationMs: inst.durationMs,
          stdout: outputs.join('\n\n').slice(0, 4000),
        })
      );

      res.json({ ok: true, command: spec.installCommand, output: outputs.join('\n\n') });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/printing/dirs/init', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      const confInfo = inspectSmbConfPrinting(getActiveSmbConf());
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        sim.directoriesReady = true;
        store.save();
        res.json({ ok: true, printDollarPath: confInfo.printDollarPath, spoolPath: confInfo.spoolPath });
        return;
      }
      for (const d of [
        { p: confInfo.spoolPath, mode: 0o1777 },
        { p: path.join(confInfo.printDollarPath, 'x64', '3'), mode: 0o775 },
        { p: path.join(confInfo.printDollarPath, 'x64', '4'), mode: 0o775 },
        { p: path.join(confInfo.printDollarPath, 'W32X86', '3'), mode: 0o775 },
      ]) {
        fs.mkdirSync(d.p, { recursive: true });
        try {
          fs.chmodSync(d.p, d.mode);
        } catch {
          // ignore
        }
      }
      res.json({ ok: true, printDollarPath: confInfo.printDollarPath, spoolPath: confInfo.spoolPath });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/printing/smbconf/preview', requireAuth, requirePrintManage, (_req, res) => {
    const current = getActiveSmbConf();
    const info = inspectSmbConfPrinting(current);
    const merged = mergePrintingStanzasIntoSmbConf(current, info.printDollarPath, info.spoolPath);
    res.json({
      before: current,
      after: merged,
      snippet: buildRecommendedPrintingSnippet(info.printDollarPath, info.spoolPath),
      changed: merged.trim() !== current.trim(),
    });
  });

  app.post('/api/printing/smbconf/apply', requireAuth, requireCapability('editConfig'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const current = getActiveSmbConf();
      const info = inspectSmbConfPrinting(current);
      const merged = mergePrintingStanzasIntoSmbConf(current, info.printDollarPath, info.spoolPath);
      const result = await applySmbConfUpdate(merged, aReq.auth!.username);
      if (!result.ok) {
        res.status(502).json({ error: result.error || 'Failed to update smb.conf.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- Print Operator Privileges ----------------

  app.post('/api/printing/privileges/grant', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const account = String(aReq.body?.account || '').trim();
      if (!isValidAdPrincipal(account)) {
        res.status(400).json({ error: 'Enter a valid AD user or group (e.g. DOMAIN\\Domain Admins).' });
        return;
      }
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        if (!sim.privileges.some((p) => p.toLowerCase() === account.toLowerCase())) {
          sim.privileges.push(account);
          sim.privileges.sort((a, b) => a.localeCompare(b));
          store.save();
        }
        res.json({ ok: true, privileges: sim.privileges });
        return;
      }
      const creds = getDnsCredentialsFromRequest(req, system);
      const exec = await runWithTempAuthFile(
        'net',
        ['rpc', 'rights', 'grant', account, 'SePrintOperatorPrivilege', '-S', 'localhost'],
        creds,
        { useKerberosFallback: true }
      );
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || exec.stdout || 'Failed to grant SePrintOperatorPrivilege.' });
        return;
      }
      res.json({ ok: true, output: exec.stdout.trim() });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/printing/privileges/revoke', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const account = String(aReq.body?.account || '').trim();
      if (!isValidAdPrincipal(account)) {
        res.status(400).json({ error: 'Invalid account name.' });
        return;
      }
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        sim.privileges = sim.privileges.filter((p) => p.toLowerCase() !== account.toLowerCase());
        store.save();
        res.json({ ok: true, privileges: sim.privileges });
        return;
      }
      const creds = getDnsCredentialsFromRequest(req, system);
      const exec = await runWithTempAuthFile(
        'net',
        ['rpc', 'rights', 'revoke', account, 'SePrintOperatorPrivilege', '-S', 'localhost'],
        creds,
        { useKerberosFallback: true }
      );
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || exec.stdout || 'Failed to revoke SePrintOperatorPrivilege.' });
        return;
      }
      res.json({ ok: true, output: exec.stdout.trim() });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- TCP Printer Discovery ----------------

  app.post('/api/printing/discover/probe', requireAuth, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const host = String(aReq.body?.host || '').trim();
      if (!isValidPrinterHost(host)) {
        res.status(400).json({ error: 'Enter a valid IP address or hostname.' });
        return;
      }
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        res.json({
          host,
          results: [
            {
              host,
              port: 9100,
              protocol: 'socket',
              suggestedUri: buildDeviceUri(host, 9100),
              latencyMs: 4,
              reachable: true,
            },
            {
              host,
              port: 631,
              protocol: 'ipp',
              suggestedUri: buildDeviceUri(host, 631),
              latencyMs: 7,
              reachable: true,
            },
          ],
        });
        return;
      }
      const results = await probeTcpPrinterHost(host);
      res.json({ host, results });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/printing/discover/scan', requireAuth, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const cidr = String(aReq.body?.cidr || '').trim();
      if (!expandCidr24OrSmaller(cidr)) {
        res.status(400).json({ error: 'Enter an IPv4 CIDR range of /24 or smaller (e.g. 192.168.1.0/24).' });
        return;
      }
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const prefix = cidr.split('/')[0].split('.').slice(0, 3).join('.');
        res.json({
          cidr,
          results: [
            {
              host: `${prefix}.40`,
              port: 9100,
              protocol: 'socket',
              suggestedUri: `socket://${prefix}.40:9100`,
              latencyMs: 3,
              reachable: true,
            },
            {
              host: `${prefix}.41`,
              port: 631,
              protocol: 'ipp',
              suggestedUri: `ipp://${prefix}.41:631/ipp/print`,
              latencyMs: 6,
              reachable: true,
            },
            {
              host: `${prefix}.45`,
              port: 9100,
              protocol: 'socket',
              suggestedUri: `socket://${prefix}.45:9100`,
              latencyMs: 5,
              reachable: true,
            },
          ],
        });
        return;
      }
      const results = await scanSubnetForPrinters(cidr);
      res.json({ cidr, results });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- Print Queues & Jobs ----------------

  app.get('/api/printing/printers', requireAuth, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        const queues = sim.queues.map((q) => ({
          ...q,
          activeJobs: sim.jobs.filter((j) => j.printer === q.name).length,
        }));
        res.json({ mode: system.mode, printers: queues, jobs: sim.jobs });
        return;
      }

      const [statP, statV, statL] = await Promise.all([
        runPrintBinary('lpstat', ['-p'], 8000),
        runPrintBinary('lpstat', ['-v'], 8000),
        runPrintBinary('lpstat', ['-l', '-p'], 8000),
      ]);
      const queues = statP.exitCode === 0 ? parseLpstatPrinters(statP.stdout, statV.stdout, statL.stdout) : [];

      const creds = getDnsCredentialsFromRequest(req, system);
      const rpcRes = await runWithTempAuthFile(
        'rpcclient',
        ['localhost', '-c', 'enumprinters 2'],
        creds,
        { useKerberosFallback: true, timeoutMs: 8000 }
      );
      if (rpcRes.exitCode === 0) {
        const driverMap = parseRpcEnumPrinters(rpcRes.stdout);
        for (const q of queues) {
          q.boundDriver = driverMap.get(q.name) || null;
        }
      }

      const jobsRes = await runPrintBinary('lpq', ['-a'], 6000);
      const jobs = jobsRes.exitCode === 0 ? parseLpqJobs(jobsRes.stdout) : [];
      res.json({ mode: system.mode, printers: queues, jobs });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/printing/printers', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const name = String(aReq.body?.name || '').trim();
      const deviceUri = String(aReq.body?.deviceUri || '').trim();
      const description = String(aReq.body?.description || '').trim().slice(0, 120);
      const location = String(aReq.body?.location || '').trim().slice(0, 120);
      const mode: 'raw' | 'ppd' = aReq.body?.mode === 'ppd' ? 'ppd' : 'raw';
      const shared = aReq.body?.shared !== false;
      const publishInAd = Boolean(aReq.body?.publishInAd);
      const boundDriver = String(aReq.body?.boundDriver || '').trim() || null;

      if (!isValidQueueName(name)) {
        res.status(400).json({ error: 'Queue name must start with a letter/number and contain only letters, numbers, dot, underscore, or hyphen.' });
        return;
      }
      if (!isValidDeviceUri(deviceUri)) {
        res.status(400).json({ error: 'Enter a valid printer URI (socket://, ipp://, ipps://, lpd://, http://, or https://).' });
        return;
      }
      if (boundDriver && !isValidDriverName(boundDriver)) {
        res.status(400).json({ error: 'Invalid Windows driver name.' });
        return;
      }

      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        if (sim.queues.some((q) => q.name.toLowerCase() === name.toLowerCase())) {
          res.status(409).json({ error: `Print queue "${name}" already exists.` });
          return;
        }
        const created = {
          name,
          description,
          location,
          deviceUri,
          mode,
          enabled: true,
          acceptingJobs: true,
          shared,
          publishInAd,
          state: 'idle' as const,
          stateReason: '',
          boundDriver,
          activeJobs: 0,
        };
        sim.queues.push(created);
        if (boundDriver) {
          const drv = sim.drivers.find((d) => d.name === boundDriver);
          if (drv && !drv.assignedQueues.includes(name)) drv.assignedQueues.push(name);
        }
        store.save();
        res.status(201).json({ ok: true, printer: created });
        return;
      }

      const args = ['-p', name, '-E', '-v', deviceUri];
      if (mode === 'raw') args.push('-m', 'raw');
      if (description) args.push('-D', description);
      if (location) args.push('-L', location);
      args.push('-o', `printer-is-shared=${shared ? 'true' : 'false'}`);

      const exec = await runPrintBinary('lpadmin', args, 15_000);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to create CUPS print queue.' });
        return;
      }

      if (boundDriver) {
        const creds = getDnsCredentialsFromRequest(req, system);
        await runWithTempAuthFile(
          'rpcclient',
          ['localhost', '-c', `setdriver "${name}" "${boundDriver}"`],
          creds,
          { useKerberosFallback: true }
        );
      }

      store.appendAudit(
        createAuditEntry({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'config',
          summary: `Created print queue ${name} (${deviceUri})`,
          command: exec.command,
          mode: system.mode,
          exitCode: 0,
          durationMs: exec.durationMs,
          stdout: exec.stdout,
        })
      );
      res.status(201).json({ ok: true, command: exec.command });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.put('/api/printing/printers/:name', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const name = String(aReq.params.name || '').trim();
      if (!isValidQueueName(name)) {
        res.status(400).json({ error: 'Invalid queue name.' });
        return;
      }
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        const q = sim.queues.find((item) => item.name === name);
        if (!q) {
          res.status(404).json({ error: `Queue "${name}" not found.` });
          return;
        }
        if (typeof aReq.body?.description === 'string') q.description = aReq.body.description.trim().slice(0, 120);
        if (typeof aReq.body?.location === 'string') q.location = aReq.body.location.trim().slice(0, 120);
        if (typeof aReq.body?.enabled === 'boolean') {
          q.enabled = aReq.body.enabled;
          q.state = aReq.body.enabled ? 'idle' : 'stopped';
        }
        if (typeof aReq.body?.acceptingJobs === 'boolean') q.acceptingJobs = aReq.body.acceptingJobs;
        if (typeof aReq.body?.shared === 'boolean') q.shared = aReq.body.shared;
        if (typeof aReq.body?.publishInAd === 'boolean') q.publishInAd = aReq.body.publishInAd;
        store.save();
        res.json({ ok: true, printer: q });
        return;
      }

      const args = ['-p', name];
      if (typeof aReq.body?.description === 'string') args.push('-D', aReq.body.description.trim().slice(0, 120));
      if (typeof aReq.body?.location === 'string') args.push('-L', aReq.body.location.trim().slice(0, 120));
      if (typeof aReq.body?.shared === 'boolean') args.push('-o', `printer-is-shared=${aReq.body.shared ? 'true' : 'false'}`);
      if (args.length > 2) {
        const r = await runPrintBinary('lpadmin', args);
        if (r.exitCode !== 0) {
          res.status(502).json({ error: r.stderr || 'Failed to update print queue.' });
          return;
        }
      }
      if (typeof aReq.body?.enabled === 'boolean') {
        await runPrintBinary(aReq.body.enabled ? 'cupsenable' : 'cupsdisable', [name]);
      }
      if (typeof aReq.body?.acceptingJobs === 'boolean') {
        await runPrintBinary(aReq.body.acceptingJobs ? 'cupsaccept' : 'cupsreject', [name]);
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.delete('/api/printing/printers/:name', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const name = String(aReq.params.name || '').trim();
      if (!isValidQueueName(name)) {
        res.status(400).json({ error: 'Invalid queue name.' });
        return;
      }
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        sim.queues = sim.queues.filter((q) => q.name !== name);
        sim.jobs = sim.jobs.filter((j) => j.printer !== name);
        for (const d of sim.drivers) d.assignedQueues = d.assignedQueues.filter((q) => q !== name);
        store.save();
        res.json({ ok: true });
        return;
      }
      const exec = await runPrintBinary('lpadmin', ['-x', name]);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to delete print queue.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/printing/printers/:name/test-page', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const name = String(aReq.params.name || '').trim();
      if (!isValidQueueName(name)) {
        res.status(400).json({ error: 'Invalid queue name.' });
        return;
      }
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        const jobId = String(Math.floor(105 + Math.random() * 800));
        sim.jobs.push({
          id: jobId,
          printer: name,
          owner: aReq.auth!.username,
          title: 'Samba Print Test Page',
          sizeBytes: 1024,
          submittedAt: new Date().toISOString(),
          status: 'queued',
        });
        store.save();
        res.json({ ok: true, jobId });
        return;
      }
      const exec = await runPrintBinary('lp', ['-d', name, '-t', 'Samba Print Test Page', '/usr/share/cups/data/testprint']);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to queue test page.' });
        return;
      }
      res.json({ ok: true, output: exec.stdout.trim() });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/printing/printers/:name/bind-driver', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const name = String(aReq.params.name || '').trim();
      const driverName = String(aReq.body?.driverName || '').trim();
      if (!isValidQueueName(name) || !isValidDriverName(driverName)) {
        res.status(400).json({ error: 'Invalid queue or driver name.' });
        return;
      }
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        const q = sim.queues.find((item) => item.name === name);
        if (!q) {
          res.status(404).json({ error: `Queue "${name}" not found.` });
          return;
        }
        for (const d of sim.drivers) {
          d.assignedQueues = d.assignedQueues.filter((item) => item !== name);
          if (d.name === driverName) d.assignedQueues.push(name);
        }
        q.boundDriver = driverName;
        store.save();
        res.json({ ok: true });
        return;
      }
      const creds = getDnsCredentialsFromRequest(req, system);
      const exec = await runWithTempAuthFile(
        'rpcclient',
        ['localhost', '-c', `setdriver "${name}" "${driverName}"`],
        creds,
        { useKerberosFallback: true }
      );
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || exec.stdout || 'Failed to bind Windows driver.' });
        return;
      }
      res.json({ ok: true, output: exec.stdout.trim() });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.delete('/api/printing/jobs/:id', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const id = String(aReq.params.id || '').trim();
      if (!isValidJobId(id)) {
        res.status(400).json({ error: 'Invalid print job ID.' });
        return;
      }
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        sim.jobs = sim.jobs.filter((j) => j.id !== id);
        store.save();
        res.json({ ok: true });
        return;
      }
      const exec = await runPrintBinary('lprm', [id]);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to cancel print job.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- Windows Drivers ([print$]) & Staging Helpers ----------------

  app.get('/api/printing/drivers', requireAuth, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        res.json({
          mode: system.mode,
          drivers: sim.drivers,
          stagedPackages: sim.stagedPackages,
        });
        return;
      }

      const creds = getDnsCredentialsFromRequest(req, system);
      const [drvRes, prnRes] = await Promise.all([
        runWithTempAuthFile('rpcclient', ['localhost', '-c', 'enumdrivers 3'], creds, { useKerberosFallback: true }),
        runWithTempAuthFile('rpcclient', ['localhost', '-c', 'enumprinters 2'], creds, { useKerberosFallback: true }),
      ]);
      const drivers = drvRes.exitCode === 0 ? parseRpcEnumDrivers(drvRes.stdout) : [];
      if (prnRes.exitCode === 0) {
        const map = parseRpcEnumPrinters(prnRes.stdout);
        for (const [printerName, driverName] of map.entries()) {
          const hit = drivers.find((d) => d.name === driverName);
          if (hit && !hit.assignedQueues.includes(printerName)) {
            hit.assignedQueues.push(printerName);
          }
        }
      }
      res.json({
        mode: system.mode,
        drivers,
        stagedPackages: listStagedDriverPackages(),
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/printing/drivers/parse-inf', requireAuth, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const filename = String(aReq.body?.filename || 'driver.inf').trim();
      const content = String(aReq.body?.content || '');
      if (!content || content.length > 2 * 1024 * 1024) {
        res.status(400).json({ error: 'Provide a valid .inf file under 2 MB.' });
        return;
      }
      res.json(parseWindowsInfFile(filename, content));
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post(
    '/api/printing/drivers/stage',
    express.json({ limit: '35mb' }),
    requireAuth,
    requirePrintManage,
    async (req, res) => {
      try {
        const aReq = req as unknown as AuthedReq;
        const rawFiles = Array.isArray(aReq.body?.files) ? aReq.body.files : [];
        const uploads = rawFiles
          .filter((f): f is { filename: string; contentBase64: string } =>
            Boolean(f && typeof f === 'object' && typeof f.filename === 'string' && typeof f.contentBase64 === 'string')
          )
          .map((f) => ({ filename: f.filename, contentBase64: f.contentBase64 }));
        const zipBase64 = typeof aReq.body?.zipBase64 === 'string' ? aReq.body.zipBase64 : undefined;
        const zipFilename = typeof aReq.body?.zipFilename === 'string' ? aReq.body.zipFilename : undefined;

        if (uploads.length === 0 && !zipBase64) {
          res.status(400).json({ error: 'Upload a driver .zip archive or individual driver files (.inf, .dll, .gpd, etc.).' });
          return;
        }

        const pkg = stageDriverPackageFromFiles(uploads, zipBase64, zipFilename);
        const system = await inspectSystemStatus();
        if (system.mode === 'simulator') {
          const sim = ensureSimPrintingState(store, system.realm);
          sim.stagedPackages.unshift(pkg);
          store.save();
        }
        res.status(201).json({ ok: true, package: pkg });
      } catch (err) {
        sendError(res, err, 400);
      }
    }
  );

  app.post('/api/printing/drivers/register', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const packageId = String(aReq.body?.packageId || '').trim();
      const modelName = String(aReq.body?.modelName || '').trim();
      const bindQueue = String(aReq.body?.bindQueue || '').trim();
      const driverFile = String(aReq.body?.driverFile || '').trim();
      const configFile = String(aReq.body?.configFile || '').trim();
      const dataFile = String(aReq.body?.dataFile || '').trim();
      const helpFile = String(aReq.body?.helpFile || '').trim();
      const version: 'v3' | 'v4' = aReq.body?.version === 'v4' ? 'v4' : 'v3';

      if (!isValidDriverName(modelName)) {
        res.status(400).json({ error: 'Invalid Windows driver model name.' });
        return;
      }
      if (bindQueue && !isValidQueueName(bindQueue)) {
        res.status(400).json({ error: 'Invalid queue name.' });
        return;
      }

      const system = await inspectSystemStatus();
      const confInfo = inspectSmbConfPrinting(getActiveSmbConf());
      const subVer = version === 'v4' ? '4' : '3';
      const addDriverArg = `${modelName}:${driverFile || 'unidrv.dll'}:${dataFile || 'generic.gpd'}:${configFile || 'unidrvui.dll'}:${helpFile || 'NULL'}:NULL:RAW:NULL`;

      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        let drv = sim.drivers.find((d) => d.name === modelName);
        if (!drv) {
          drv = {
            name: modelName,
            architecture: 'Windows x64',
            version,
            environment: 'Windows x64',
            driverFile: driverFile || 'unidrv.dll',
            configFile: configFile || 'unidrvui.dll',
            dataFile: dataFile || 'generic.gpd',
            helpFile: helpFile || '',
            assignedQueues: [],
          } satisfies WindowsPrintDriver;
          sim.drivers.push(drv);
        }
        if (bindQueue) {
          const q = sim.queues.find((item) => item.name === bindQueue);
          if (q) {
            q.boundDriver = modelName;
            if (!drv.assignedQueues.includes(bindQueue)) drv.assignedQueues.push(bindQueue);
          }
        }
        if (packageId) {
          const pkg = sim.stagedPackages.find((p) => p.id === packageId);
          if (pkg && !pkg.registeredModels.includes(modelName)) {
            pkg.registeredModels.push(modelName);
          }
        }
        store.save();
        res.json({
          ok: true,
          command: `rpcclient localhost -c 'adddriver "Windows x64" "${addDriverArg}" ${subVer}'`,
          driver: drv,
        });
        return;
      }

      // Live: copy staged files into [print$]/x64/{3|4}
      if (packageId && isValidStagedId(packageId)) {
        const pkgs = listStagedDriverPackages();
        const pkg = pkgs.find((p) => p.id === packageId);
        if (!pkg) {
          res.status(404).json({ error: 'Staged driver package not found.' });
          return;
        }
        const destDir = path.join(confInfo.printDollarPath, 'x64', subVer);
        fs.mkdirSync(destDir, { recursive: true });
        for (const f of pkg.files) {
          const src = path.join(pkg.stagedDir, f);
          if (fs.existsSync(src)) {
            fs.copyFileSync(src, path.join(destDir, f));
          }
        }
        if (!pkg.registeredModels.includes(modelName)) {
          pkg.registeredModels.push(modelName);
          saveStagedDriverPackageMeta(pkg);
        }
      }

      const creds = getDnsCredentialsFromRequest(req, system);
      const exec = await runWithTempAuthFile(
        'rpcclient',
        ['localhost', '-c', `adddriver "Windows x64" "${addDriverArg}" ${subVer}`],
        creds,
        { useKerberosFallback: true, timeoutMs: 25_000 }
      );
      if (exec.exitCode !== 0) {
        res.status(502).json({
          error: exec.stderr || exec.stdout || 'rpcclient adddriver failed. For v4 or complex drivers, use the Windows PowerShell / Print Management helper.',
          command: exec.command,
        });
        return;
      }

      if (bindQueue) {
        await runWithTempAuthFile(
          'rpcclient',
          ['localhost', '-c', `setdriver "${bindQueue}" "${modelName}"`],
          creds,
          { useKerberosFallback: true }
        );
      }

      res.json({ ok: true, command: exec.command, output: exec.stdout.trim() });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.delete('/api/printing/drivers/staged/:id', requireAuth, requirePrintManage, async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const id = String(aReq.params.id || '').trim();
      if (!isValidStagedId(id)) {
        res.status(400).json({ error: 'Invalid staged package ID.' });
        return;
      }
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimPrintingState(store, system.realm);
        sim.stagedPackages = sim.stagedPackages.filter((p) => p.id !== id);
        store.save();
      }
      deleteStagedDriverPackage(id);
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });
}

export { DEFAULT_PRINT_DOLLAR_PATH, DEFAULT_SPOOL_PATH };
