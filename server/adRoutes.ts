import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Express, RequestHandler, Response } from 'express';
import type {
  AuthUser,
  CapabilitySet,
  CommandReportResponse,
  DomainBackupRecord,
  DomainPasswordSettings,
  DrsReplicationLink,
  SystemStatus,
} from '../src/types.ts';
import type { StateStore } from './store.ts';
import type { DnsToolCredentials } from './dns.ts';
import {
  BACKUPS_DIR,
  buildSimFsmoRoles,
  cleanSambaError,
  compareDomainLevels,
  ensureSimBackups,
  ensureSimComputers,
  ensureSimLocalUsers,
  ensureSimPasswordSettings,
  ensureSimPsos,
  ensureSimSites,
  isValidBackupFilename,
  isValidCidr,
  isValidComputerName,
  isValidDomainLevel,
  isValidPsoName,
  isValidSamAccount,
  isValidSiteName,
  isValidSpn,
  listDiskBackups,
  parseDelegationOutput,
  parseDomainLevelOutput,
  parseDrsShowRepl,
  parseFsmoShow,
  parseLocalPdbeditList,
  parsePasswordSettings,
  probeClockStatus,
  probeLdapsCertificate,
  recordSmbConfRevision,
  runAllowlistedBinary,
  runSambaToolAuth,
  setLocalSambaPassword,
} from './adOps.ts';

interface AuthedReq extends Express.Request {
  auth?: AuthUser;
  params: Record<string, string>;
  query: Record<string, unknown>;
  body: Record<string, unknown>;
}

export interface AdRoutesDeps {
  app: Express;
  store: StateStore;
  requireAuth: RequestHandler;
  requireCapability: (cap: keyof CapabilitySet) => RequestHandler;
  inspectSystemStatus: () => Promise<SystemStatus>;
  getDnsCredentialsFromRequest: (req: AuthedReq, system: SystemStatus) => DnsToolCredentials | null;
  sendError: (res: Response, err: unknown, status?: number) => void;
  applySmbConfUpdate?: (newContent: string, actor: string) => Promise<{ ok: boolean; error?: string }>;
}

function isValidSafeUsername(name: string): boolean {
  return /^[a-z_][a-z0-9_.-]{0,31}$/i.test(name.trim()) && !name.startsWith('-');
}

function safeDn(dn: string): boolean {
  const s = dn.trim();
  return s.length > 0 && s.length <= 512 && !/[\0\r\n]/.test(s) && !s.startsWith('-');
}

const AVAILABLE_LEVELS = ['2008_R2', '2012', '2012_R2', '2016'];

function parseLiveComputersLdif(stdout: string, baseDn: string | null): Array<{
  name: string;
  samAccountName: string;
  dn: string;
  ouDn: string;
  dnsHostName: string;
  operatingSystem: string;
  operatingSystemVersion: string;
  description: string;
  enabled: boolean;
  lastLogon: string | null;
  spns: string[];
}> {
  const blocks = stdout.split(/\r?\n\r?\n/);
  const items: Array<{
    name: string;
    samAccountName: string;
    dn: string;
    ouDn: string;
    dnsHostName: string;
    operatingSystem: string;
    operatingSystemVersion: string;
    description: string;
    enabled: boolean;
    lastLogon: string | null;
    spns: string[];
  }> = [];

  for (const block of blocks) {
    const lines = block.split(/\r?\n/);
    const map = new Map<string, string[]>();
    let lastKey = '';
    for (const raw of lines) {
      if (raw.startsWith('#') || !raw.trim()) continue;
      if (raw.startsWith(' ') && lastKey) {
        const arr = map.get(lastKey) || [];
        if (arr.length > 0) arr[arr.length - 1] += raw.trim();
        continue;
      }
      const idx = raw.indexOf(':');
      if (idx <= 0) continue;
      const key = raw.slice(0, idx).trim().toLowerCase();
      const val = raw.slice(idx + 1).replace(/^:?\s*/, '').trim();
      lastKey = key;
      const arr = map.get(key) || [];
      arr.push(val);
      map.set(key, arr);
    }
    const dn = map.get('dn')?.[0] || '';
    const sam = map.get('samaccountname')?.[0] || '';
    if (!dn || !sam) continue;
    const name = map.get('cn')?.[0] || sam.replace(/\$$/, '');
    const uac = Number(map.get('useraccountcontrol')?.[0] || 0);
    const enabled = (uac & 2) === 0;
    const firstComma = dn.indexOf(',');
    const ouDn = firstComma > 0 ? dn.slice(firstComma + 1) : baseDn || '';
    items.push({
      name,
      samAccountName: sam,
      dn,
      ouDn,
      dnsHostName: map.get('dnshostname')?.[0] || '',
      operatingSystem: map.get('operatingsystem')?.[0] || 'Unknown',
      operatingSystemVersion: map.get('operatingsystemversion')?.[0] || '',
      description: map.get('description')?.[0] || '',
      enabled,
      lastLogon: null,
      spns: map.get('serviceprincipalname') || [],
    });
  }
  return items.sort((a, b) => a.name.localeCompare(b.name));
}

export function registerAdOpsRoutes(deps: AdRoutesDeps): void {
  const { app, store, requireAuth, requireCapability, inspectSystemStatus, getDnsCredentialsFromRequest, sendError } = deps;

  // ---------------- AD Computers & SPNs ----------------

  app.get('/api/computers', requireAuth, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.role === 'standalone') {
        res.status(400).json({ error: 'AD Computers are only available on Active Directory domains.' });
        return;
      }
      if (system.mode === 'simulator') {
        const computers = ensureSimComputers(store, system.realm, system.baseDn);
        res.json({ mode: system.mode, computers, checkedAt: new Date().toISOString() });
        return;
      }

      const creds = getDnsCredentialsFromRequest(req as unknown as AuthedReq, system);
      const args = [
        'computer',
        'list',
      ];
      // Prefer ldap/ldbsearch style listing with attributes via samba-tool computer show fallback
      const listExec = await runSambaToolAuth(args, creds);
      if (listExec.exitCode !== 0) {
        res.status(502).json({ error: listExec.stderr || 'Failed to list AD computers.', command: listExec.command });
        return;
      }

      // Attempt detailed attribute fetch via ldap/ldb query on local DC if available
      const baseDn = system.baseDn || '';
      const computers = listExec.stdout
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((sam) => {
          const cleanName = sam.replace(/\$$/, '');
          return {
            name: cleanName,
            samAccountName: sam.endsWith('$') ? sam : `${sam}$`,
            dn: `CN=${cleanName},CN=Computers,${baseDn}`,
            ouDn: `CN=Computers,${baseDn}`,
            dnsHostName: system.realm ? `${cleanName.toLowerCase()}.${system.realm.toLowerCase()}` : '',
            operatingSystem: 'Domain Computer',
            operatingSystemVersion: '',
            description: '',
            enabled: true,
            lastLogon: null as string | null,
            spns: [] as string[],
          };
        })
        .sort((a, b) => a.name.localeCompare(b.name));

      // Try enriching with net ads search on ad_dc
      if (system.role === 'ad_dc' && baseDn) {
        const ldbRes = await runAllowlistedBinary('net', ['ads', 'search', '(objectClass=computer)', 'cn', 'sAMAccountName', 'dNSHostName', 'operatingSystem', 'operatingSystemVersion', 'description', 'userAccountControl', 'servicePrincipalName'], 10000);
        if (ldbRes.exitCode === 0 && ldbRes.stdout.includes('dn:')) {
          const parsed = parseLiveComputersLdif(ldbRes.stdout, baseDn);
          if (parsed.length > 0) {
            res.json({ mode: system.mode, computers: parsed, checkedAt: new Date().toISOString() });
            return;
          }
        }
      }

      res.json({ mode: system.mode, computers, checkedAt: new Date().toISOString() });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/computers', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      if (system.role === 'standalone') {
        res.status(400).json({ error: 'AD Computers require an Active Directory domain.' });
        return;
      }
      const name = String(aReq.body?.name || '').trim().toUpperCase();
      const description = String(aReq.body?.description || '').trim().slice(0, 200);
      const ouDn = String(aReq.body?.ouDn || '').trim();
      if (!isValidComputerName(name)) {
        res.status(400).json({ error: 'Computer name must be 1-15 alphanumeric characters or hyphens.' });
        return;
      }
      if (ouDn && !safeDn(ouDn)) {
        res.status(400).json({ error: 'Invalid OU DN.' });
        return;
      }
      if (system.mode === 'simulator') {
        const list = ensureSimComputers(store, system.realm, system.baseDn);
        if (list.some((c) => c.name.toLowerCase() === name.toLowerCase())) {
          res.status(409).json({ error: `Computer "${name}" already exists.` });
          return;
        }
        const domain = (system.realm || 'corp.example.com').toLowerCase();
        const rootDn = system.baseDn || `DC=${domain.split('.').join(',DC=')}`;
        const targetOu = ouDn || `CN=Computers,${rootDn}`;
        list.push({
          name,
          samAccountName: `${name}$`,
          dn: `CN=${name},${targetOu}`,
          ouDn: targetOu,
          dnsHostName: `${name.toLowerCase()}.${domain}`,
          operatingSystem: 'Windows / Linux Workstation',
          operatingSystemVersion: '',
          description,
          enabled: true,
          lastLogon: null,
          spns: [`HOST/${name.toLowerCase()}.${domain}`],
        });
        store.save();
        store.appendAudit({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'domain',
          summary: `Created AD computer account "${name}$"`,
          command: `samba-tool computer create ${name}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: 40,
          stdout: `Computer '${name}' created successfully`,
          stderr: '',
        });
        res.status(201).json({ ok: true });
        return;
      }

      const creds = getDnsCredentialsFromRequest(aReq, system);
      const args = ['computer', 'create', name];
      if (description) args.push(`--description=${description}`);
      if (ouDn) args.push(`--computerou=${ouDn}`);
      const exec = await runSambaToolAuth(args, creds);
      store.appendAudit({
        actor: aReq.auth!.username,
        actorType: aReq.auth!.accountType,
        category: 'domain',
        summary: exec.exitCode === 0 ? `Created AD computer "${name}$"` : `Failed creating AD computer "${name}$"`,
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 500),
        stderr: exec.stderr.slice(0, 500),
      });
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to create computer account.', command: exec.command });
        return;
      }
      res.status(201).json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.put('/api/computers/:name', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const name = String(aReq.params.name || '').trim().replace(/\$$/, '');
      if (!isValidComputerName(name)) {
        res.status(400).json({ error: 'Invalid computer name.' });
        return;
      }
      const action = String(aReq.body?.action || '').trim();
      if (system.mode === 'simulator') {
        const list = ensureSimComputers(store, system.realm, system.baseDn);
        const target = list.find((c) => c.name.toLowerCase() === name.toLowerCase());
        if (!target) {
          res.status(404).json({ error: `Computer "${name}" not found.` });
          return;
        }
        if (action === 'enable') target.enabled = true;
        else if (action === 'disable') target.enabled = false;
        else if (action === 'move' && typeof aReq.body?.ouDn === 'string' && safeDn(aReq.body.ouDn)) {
          target.ouDn = aReq.body.ouDn.trim();
          target.dn = `CN=${target.name},${target.ouDn}`;
        } else if (typeof aReq.body?.description === 'string') {
          target.description = aReq.body.description.trim().slice(0, 200);
        }
        store.save();
        res.json({ ok: true, computer: target });
        return;
      }

      const creds = getDnsCredentialsFromRequest(aReq, system);
      let args: string[] | null = null;
      if (action === 'enable') args = ['computer', 'enable', name];
      else if (action === 'disable') args = ['computer', 'disable', name];
      else if (action === 'move' && typeof aReq.body?.ouDn === 'string' && safeDn(aReq.body.ouDn)) {
        args = ['computer', 'move', name, aReq.body.ouDn.trim()];
      }
      if (!args) {
        res.status(400).json({ error: 'Unsupported computer action.' });
        return;
      }
      const exec = await runSambaToolAuth(args, creds);
      store.appendAudit({
        actor: aReq.auth!.username,
        actorType: aReq.auth!.accountType,
        category: 'domain',
        summary: `Updated AD computer "${name}$" (${action})`,
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 500),
        stderr: exec.stderr.slice(0, 500),
      });
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || `Failed to ${action} computer "${name}".` });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.delete('/api/computers/:name', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const name = String(aReq.params.name || '').trim().replace(/\$$/, '');
      if (!isValidComputerName(name)) {
        res.status(400).json({ error: 'Invalid computer name.' });
        return;
      }
      if (system.mode === 'simulator') {
        const list = ensureSimComputers(store, system.realm, system.baseDn);
        const idx = list.findIndex((c) => c.name.toLowerCase() === name.toLowerCase());
        if (idx === -1) {
          res.status(404).json({ error: `Computer "${name}" not found.` });
          return;
        }
        list.splice(idx, 1);
        store.save();
        store.appendAudit({
          actor: aReq.auth!.username,
          actorType: aReq.auth!.accountType,
          category: 'domain',
          summary: `Deleted AD computer "${name}$"`,
          command: `samba-tool computer delete ${name}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: 30,
          stdout: `Deleted computer '${name}'`,
          stderr: '',
        });
        res.json({ ok: true });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['computer', 'delete', name], creds);
      store.appendAudit({
        actor: aReq.auth!.username,
        actorType: aReq.auth!.accountType,
        category: 'domain',
        summary: `Deleted AD computer "${name}$"`,
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 500),
        stderr: exec.stderr.slice(0, 500),
      });
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || `Failed to delete computer "${name}".` });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/computers/:name/spns', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const name = String(aReq.params.name || '').trim().replace(/\$$/, '');
      const spn = String(aReq.body?.spn || '').trim();
      if (!isValidComputerName(name) || !isValidSpn(spn)) {
        res.status(400).json({ error: 'Provide a valid computer name and SPN (e.g. HTTP/files01.corp.local).' });
        return;
      }
      if (system.mode === 'simulator') {
        const list = ensureSimComputers(store, system.realm, system.baseDn);
        const comp = list.find((c) => c.name.toLowerCase() === name.toLowerCase());
        if (!comp) {
          res.status(404).json({ error: 'Computer not found.' });
          return;
        }
        if (!comp.spns.some((s) => s.toLowerCase() === spn.toLowerCase())) {
          comp.spns.push(spn);
          store.save();
        }
        res.json({ ok: true, spns: comp.spns });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['spn', 'add', spn, `${name}$`], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to add SPN.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.delete('/api/computers/:name/spns', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const name = String(aReq.params.name || '').trim().replace(/\$$/, '');
      const spn = String(aReq.body?.spn || '').trim();
      if (!isValidComputerName(name) || !isValidSpn(spn)) {
        res.status(400).json({ error: 'Invalid computer name or SPN.' });
        return;
      }
      if (system.mode === 'simulator') {
        const list = ensureSimComputers(store, system.realm, system.baseDn);
        const comp = list.find((c) => c.name.toLowerCase() === name.toLowerCase());
        if (!comp) {
          res.status(404).json({ error: 'Computer not found.' });
          return;
        }
        comp.spns = comp.spns.filter((s) => s.toLowerCase() !== spn.toLowerCase());
        store.save();
        res.json({ ok: true, spns: comp.spns });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['spn', 'delete', spn, `${name}$`], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to delete SPN.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- DC Health: DRS, FSMO, DBCheck, SYSVOL Check, Sites, Platform ----------------

  app.get('/api/health/drs', requireAuth, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.role === 'standalone') {
        res.status(400).json({ error: 'DRS replication requires an Active Directory domain.' });
        return;
      }
      if (system.mode === 'simulator') {
        const rootDn = system.baseDn || 'DC=corp,DC=example,DC=com';
        const now = new Date().toISOString();
        const links: DrsReplicationLink[] = [
          {
            direction: 'inbound',
            namingContext: rootDn,
            partner: 'DC02',
            site: 'Default-First-Site-Name',
            lastAttemptAt: now,
            lastSuccessAt: now,
            consecutiveFailures: 0,
            status: 'ok',
          },
          {
            direction: 'inbound',
            namingContext: `CN=Configuration,${rootDn}`,
            partner: 'DC02',
            site: 'Default-First-Site-Name',
            lastAttemptAt: now,
            lastSuccessAt: now,
            consecutiveFailures: 0,
            status: 'ok',
          },
          {
            direction: 'outbound',
            namingContext: rootDn,
            partner: 'DC02',
            site: 'Default-First-Site-Name',
            lastAttemptAt: now,
            lastSuccessAt: now,
            consecutiveFailures: 0,
            status: 'ok',
          },
        ];
        res.json({
          mode: system.mode,
          checkedAt: now,
          dcName: system.hostname,
          links,
          healthy: true,
          rawOutput: `==== INBOUND NEIGHBORS ====\n${rootDn}\n  Default-First-Site-Name\\DC02 via RPC\n    0 consecutive failure(s).\n    Last success @ ${now}`,
          commandPreview: `samba-tool drs showrepl`,
        });
        return;
      }
      const creds = getDnsCredentialsFromRequest(req as unknown as AuthedReq, system);
      const exec = await runSambaToolAuth(['drs', 'showrepl'], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to query DRS replication.', command: exec.command });
        return;
      }
      const links = parseDrsShowRepl(exec.stdout);
      res.json({
        mode: system.mode,
        checkedAt: new Date().toISOString(),
        dcName: system.hostname,
        links,
        healthy: links.every((l) => l.status === 'ok'),
        rawOutput: exec.stdout.trim(),
        commandPreview: exec.command,
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/health/drs/kcc', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const ranAt = new Date().toISOString();
      if (system.mode === 'simulator') {
        const report: CommandReportResponse = {
          ok: true,
          mode: system.mode,
          command: 'samba-tool drs kcc',
          exitCode: 0,
          durationMs: 120,
          summary: 'Knowledge Consistency Checker (KCC) completed cleanly (simulator).',
          stdout: 'Consistency check on ' + system.hostname + ' successful.',
          stderr: '',
          ranAt,
        };
        res.json(report);
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['drs', 'kcc'], creds);
      res.json({
        ok: exec.exitCode === 0,
        mode: system.mode,
        command: exec.command,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        summary: exec.exitCode === 0 ? 'KCC topology check succeeded.' : 'KCC check returned errors.',
        stdout: exec.stdout.trim(),
        stderr: exec.stderr.trim(),
        ranAt,
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.get('/api/health/fsmo', requireAuth, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.role === 'standalone') {
        res.status(400).json({ error: 'FSMO roles require an Active Directory domain.' });
        return;
      }
      if (system.mode === 'simulator') {
        const roles = buildSimFsmoRoles(system.hostname, system.realm, system.baseDn);
        res.json({
          mode: system.mode,
          checkedAt: new Date().toISOString(),
          roles,
          rawOutput: roles.map((r) => `${r.label} owner: ${r.ownerDn}`).join('\n'),
          commandPreview: 'samba-tool fsmo show',
        });
        return;
      }
      const creds = getDnsCredentialsFromRequest(req as unknown as AuthedReq, system);
      const exec = await runSambaToolAuth(['fsmo', 'show'], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to query FSMO roles.' });
        return;
      }
      res.json({
        mode: system.mode,
        checkedAt: new Date().toISOString(),
        roles: parseFsmoShow(exec.stdout, system.hostname),
        rawOutput: exec.stdout.trim(),
        commandPreview: exec.command,
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/health/fsmo/transfer', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const role = String(aReq.body?.role || '').trim();
      if (!['schema', 'naming', 'pdc', 'rid', 'infrastructure', 'domaindns', 'forestdns', 'all'].includes(role)) {
        res.status(400).json({ error: 'Invalid FSMO role key.' });
        return;
      }
      const ranAt = new Date().toISOString();
      if (system.mode === 'simulator') {
        res.json({
          ok: true,
          mode: system.mode,
          command: `samba-tool fsmo transfer --role=${role}`,
          exitCode: 0,
          durationMs: 180,
          summary: `FSMO role "${role}" transferred to ${system.hostname} (simulator).`,
          stdout: `FSMO transfer of '${role}' role successful`,
          stderr: '',
          ranAt,
        });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['fsmo', 'transfer', `--role=${role}`], creds);
      store.appendAudit({
        actor: aReq.auth!.username,
        actorType: aReq.auth!.accountType,
        category: 'domain',
        summary: `Transferred FSMO role "${role}"`,
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 500),
        stderr: exec.stderr.slice(0, 500),
      });
      res.json({
        ok: exec.exitCode === 0,
        mode: system.mode,
        command: exec.command,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        summary: exec.exitCode === 0 ? `Transferred "${role}" role successfully.` : 'FSMO transfer failed.',
        stdout: exec.stdout.trim(),
        stderr: exec.stderr.trim(),
        ranAt,
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/health/fsmo/seize', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const role = String(aReq.body?.role || '').trim();
      if (!['schema', 'naming', 'pdc', 'rid', 'infrastructure', 'domaindns', 'forestdns', 'all'].includes(role)) {
        res.status(400).json({ error: 'Invalid FSMO role key.' });
        return;
      }
      const ranAt = new Date().toISOString();
      if (system.mode === 'simulator') {
        res.json({
          ok: true,
          mode: system.mode,
          command: `samba-tool fsmo seize --role=${role} --force`,
          exitCode: 0,
          durationMs: 210,
          summary: `FSMO role "${role}" seized on ${system.hostname} (simulator).`,
          stdout: `FSMO seize of '${role}' role successful`,
          stderr: '',
          ranAt,
        });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['fsmo', 'seize', `--role=${role}`, '--force'], creds);
      store.appendAudit({
        actor: aReq.auth!.username,
        actorType: aReq.auth!.accountType,
        category: 'domain',
        summary: `Seized FSMO role "${role}"`,
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 500),
        stderr: exec.stderr.slice(0, 500),
      });
      res.json({
        ok: exec.exitCode === 0,
        mode: system.mode,
        command: exec.command,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        summary: exec.exitCode === 0 ? `Seized "${role}" role successfully.` : 'FSMO seize failed.',
        stdout: exec.stdout.trim(),
        stderr: exec.stderr.trim(),
        ranAt,
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/health/dbcheck', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const fix = Boolean(aReq.body?.fix);
      const ranAt = new Date().toISOString();
      if (system.mode === 'simulator') {
        res.json({
          ok: true,
          mode: system.mode,
          command: `samba-tool dbcheck --cross-ncs${fix ? ' --fix --yes' : ''}`,
          exitCode: 0,
          durationMs: 310,
          summary: fix
            ? 'Database check & repair completed with 0 errors (simulator).'
            : 'Database integrity check passed with 0 errors (simulator).',
          errorCount: 0,
          stdout: 'Checking 318 objects\nChecked 318 objects (0 errors)',
          stderr: '',
          ranAt,
        });
        return;
      }
      const args = ['dbcheck', '--cross-ncs'];
      if (fix) args.push('--fix', '--yes');
      const exec = await runSambaToolAuth(args, null, { appendAuth: false, timeoutMs: 60000 });
      const errMatch = exec.stdout.match(/Checked\s+\d+\s+objects\s*\((\d+)\s+errors?\)/i);
      const errorCount = errMatch ? Number(errMatch[1]) : exec.exitCode === 0 ? 0 : 1;
      store.appendAudit({
        actor: aReq.auth!.username,
        actorType: aReq.auth!.accountType,
        category: 'domain',
        summary: `Ran AD dbcheck (${fix ? 'fix' : 'check'}): ${errorCount} error(s)`,
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 800),
        stderr: exec.stderr.slice(0, 500),
      });
      res.json({
        ok: exec.exitCode === 0 && errorCount === 0,
        mode: system.mode,
        command: exec.command,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        summary:
          errorCount === 0 && exec.exitCode === 0
            ? 'AD database check passed with 0 errors.'
            : `AD database check reported ${errorCount} error(s).`,
        errorCount,
        stdout: exec.stdout.trim(),
        stderr: exec.stderr.trim(),
        ranAt,
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/health/sysvolcheck', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const reset = Boolean(aReq.body?.reset);
      const ranAt = new Date().toISOString();
      if (system.mode === 'simulator') {
        res.json({
          ok: true,
          mode: system.mode,
          command: reset ? 'samba-tool ntacl sysvolreset' : 'samba-tool ntacl sysvolcheck',
          exitCode: 0,
          durationMs: 240,
          summary: reset ? 'SYSVOL NT ACLs reset cleanly (simulator).' : 'SYSVOL NT ACL check passed (simulator).',
          stdout: reset ? 'SYSVOL ACLs reset successfully.' : 'SYSVOL ACLs verified OK.',
          stderr: '',
          ranAt,
        });
        return;
      }
      const args = ['ntacl', reset ? 'sysvolreset' : 'sysvolcheck'];
      const exec = await runSambaToolAuth(args, null, { appendAuth: false, timeoutMs: 60000 });
      store.appendAudit({
        actor: aReq.auth!.username,
        actorType: aReq.auth!.accountType,
        category: 'policy',
        summary: reset ? 'Ran SYSVOL ACL reset' : 'Ran SYSVOL ACL check',
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 500),
        stderr: exec.stderr.slice(0, 500),
      });
      res.json({
        ok: exec.exitCode === 0,
        mode: system.mode,
        command: exec.command,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        summary:
          exec.exitCode === 0
            ? reset
              ? 'SYSVOL ACLs reset successfully.'
              : 'SYSVOL ACL check passed.'
            : reset
              ? 'SYSVOL ACL reset failed.'
              : 'SYSVOL ACL check found mismatches.',
        stdout: exec.stdout.trim(),
        stderr: exec.stderr.trim(),
        ranAt,
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.get('/api/health/platform', requireAuth, async (_req, res) => {
    try {
      const system = await inspectSystemStatus();
      const checkedAt = new Date().toISOString();
      if (system.mode === 'simulator') {
        res.json({
          mode: system.mode,
          checkedAt,
          clock: {
            synchronized: true,
            source: 'chronyd (pool.ntp.org)',
            offsetMs: 2,
            summary: 'Synchronized via chronyd (offset 2ms).',
            rawOutput: 'Reference ID : 0A140001 (ntp.corp.local)\nSystem time  : 0.0021 seconds fast\nLeap status  : Normal',
          },
          ldaps: {
            host: system.hostname || 'dc1',
            port: 636,
            reachable: true,
            subject: system.realm ? `dc1.${system.realm.toLowerCase()}` : 'dc1.local',
            issuer: 'Samba AD Root CA',
            validFrom: new Date(Date.now() - 120 * 86_400_000).toISOString(),
            validTo: new Date(Date.now() + 245 * 86_400_000).toISOString(),
            daysRemaining: 245,
            error: null,
          },
        });
        return;
      }

      const ldapsHost = system.role === 'member' && system.targetDc ? system.targetDc : '127.0.0.1';
      const [clock, ldaps] = await Promise.all([
        probeClockStatus(),
        probeLdapsCertificate(ldapsHost, 636),
      ]);
      res.json({ mode: system.mode, checkedAt, clock, ldaps });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- Sites & Subnets ----------------

  app.get('/api/health/sites', requireAuth, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = ensureSimSites(store);
        res.json({ mode: system.mode, sites: sim.sites, subnets: sim.subnets, checkedAt: new Date().toISOString() });
        return;
      }
      const creds = getDnsCredentialsFromRequest(req as unknown as AuthedReq, system);
      const exec = await runSambaToolAuth(['sites', 'list'], creds);
      const siteNames = exec.exitCode === 0 ? exec.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean) : [];
      const subExec = await runSambaToolAuth(['sites', 'subnet', 'list'], creds);
      const subnets = subExec.exitCode === 0
        ? subExec.stdout
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean)
            .map((line) => {
              const parts = line.split(/\s+/);
              return { cidr: parts[0], site: parts.slice(1).join(' ') || '' };
            })
        : [];
      const sites = siteNames.map((name) => ({
        name,
        subnets: subnets.filter((s) => s.site.toLowerCase() === name.toLowerCase()).map((s) => s.cidr),
      }));
      res.json({ mode: system.mode, sites, subnets, checkedAt: new Date().toISOString() });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/health/sites', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const name = String(aReq.body?.name || '').trim();
      if (!isValidSiteName(name)) {
        res.status(400).json({ error: 'Invalid AD site name.' });
        return;
      }
      if (system.mode === 'simulator') {
        const sim = ensureSimSites(store);
        if (!sim.sites.some((s) => s.name.toLowerCase() === name.toLowerCase())) {
          sim.sites.push({ name, subnets: [] });
          store.save();
        }
        res.status(201).json({ ok: true });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['sites', 'create', name], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to create site.' });
        return;
      }
      res.status(201).json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.delete('/api/health/sites/:name', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const name = String(aReq.params.name || '').trim();
      if (!isValidSiteName(name)) {
        res.status(400).json({ error: 'Invalid site name.' });
        return;
      }
      if (name.toLowerCase() === 'default-first-site-name') {
        res.status(400).json({ error: 'Default-First-Site-Name cannot be deleted.' });
        return;
      }
      if (system.mode === 'simulator') {
        const sim = ensureSimSites(store);
        sim.sites = sim.sites.filter((s) => s.name.toLowerCase() !== name.toLowerCase());
        sim.subnets = sim.subnets.filter((s) => s.site.toLowerCase() !== name.toLowerCase());
        store.save();
        res.json({ ok: true });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['sites', 'remove', name], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to remove site.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/health/subnets', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const cidr = String(aReq.body?.cidr || '').trim();
      const site = String(aReq.body?.site || '').trim();
      if (!isValidCidr(cidr) || !isValidSiteName(site)) {
        res.status(400).json({ error: 'Enter a valid CIDR subnet (e.g. 10.20.4.0/24) and site name.' });
        return;
      }
      if (system.mode === 'simulator') {
        const sim = ensureSimSites(store);
        if (!sim.subnets.some((s) => s.cidr === cidr)) {
          sim.subnets.push({ cidr, site });
          const targetSite = sim.sites.find((s) => s.name.toLowerCase() === site.toLowerCase());
          if (targetSite && !targetSite.subnets.includes(cidr)) targetSite.subnets.push(cidr);
          store.save();
        }
        res.status(201).json({ ok: true });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['sites', 'subnet', 'create', cidr, site], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to create subnet.' });
        return;
      }
      res.status(201).json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.delete('/api/health/subnets', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const cidr = String(aReq.body?.cidr || '').trim();
      if (!isValidCidr(cidr)) {
        res.status(400).json({ error: 'Invalid CIDR subnet.' });
        return;
      }
      if (system.mode === 'simulator') {
        const sim = ensureSimSites(store);
        sim.subnets = sim.subnets.filter((s) => s.cidr !== cidr);
        for (const site of sim.sites) {
          site.subnets = site.subnets.filter((c) => c !== cidr);
        }
        store.save();
        res.json({ ok: true });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['sites', 'subnet', 'remove', cidr], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to remove subnet.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- Backups & smb.conf Rollback ----------------

  app.get('/api/backups', requireAuth, requireCapability('manageDomain'), async (_req, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        res.json({ mode: system.mode, backupDir: BACKUPS_DIR, backups: ensureSimBackups(store) });
        return;
      }
      const diskFiles = listDiskBackups().map((f): DomainBackupRecord => ({
        id: f.filename,
        filename: f.filename,
        type: f.filename.includes('offline') ? 'offline' : 'online',
        sizeBytes: f.sizeBytes,
        createdAt: f.createdAt,
        createdBy: 'host',
        mode: 'live',
        command: 'samba-tool domain backup',
        status: 'completed',
      }));
      res.json({ mode: system.mode, backupDir: BACKUPS_DIR, backups: diskFiles });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/backups/run', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const backupType = aReq.body?.type === 'offline' ? 'offline' : 'online';
      fs.mkdirSync(BACKUPS_DIR, { recursive: true, mode: 0o700 });
      if (system.mode === 'simulator') {
        const list = ensureSimBackups(store);
        const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
        const domain = (system.realm || 'corp.example.com').toLowerCase();
        const record: DomainBackupRecord = {
          id: `bkp-${crypto.randomUUID().slice(0, 8)}`,
          filename: `samba-backup-${domain}-${backupType}-${stamp}.tar.bz2`,
          type: backupType,
          sizeBytes: 18_000_000 + Math.floor(Math.random() * 2_000_000),
          createdAt: new Date().toISOString(),
          createdBy: aReq.auth!.username,
          mode: 'simulator',
          command: `samba-tool domain backup ${backupType} --targetdir=${BACKUPS_DIR}`,
          status: 'completed',
        };
        list.unshift(record);
        store.save();
        res.status(201).json({ ok: true, backup: record });
        return;
      }

      const creds = getDnsCredentialsFromRequest(aReq, system);
      const args =
        backupType === 'online'
          ? ['domain', 'backup', 'online', `--server=${system.targetDc || '127.0.0.1'}`, `--targetdir=${BACKUPS_DIR}`]
          : ['domain', 'backup', 'offline', `--targetdir=${BACKUPS_DIR}`];
      const exec = await runSambaToolAuth(args, backupType === 'online' ? creds : null, {
        appendAuth: backupType === 'online',
        timeoutMs: 120000,
      });
      store.appendAudit({
        actor: aReq.auth!.username,
        actorType: aReq.auth!.accountType,
        category: 'domain',
        summary: exec.exitCode === 0 ? `Created ${backupType} AD backup` : `Failed ${backupType} AD backup`,
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 500),
        stderr: exec.stderr.slice(0, 500),
      });
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || `Failed to create ${backupType} backup.` });
        return;
      }
      res.status(201).json({ ok: true, output: exec.stdout.trim() });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.delete('/api/backups/:filename', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const target = String(aReq.params.filename || '').trim();
      if (system.mode === 'simulator') {
        const list = ensureSimBackups(store);
        const idx = list.findIndex((b) => b.id === target || b.filename === target);
        if (idx !== -1) {
          list.splice(idx, 1);
          store.save();
        }
        res.json({ ok: true });
        return;
      }
      if (!isValidBackupFilename(target)) {
        res.status(400).json({ error: 'Invalid backup filename.' });
        return;
      }
      const fullPath = path.resolve(BACKUPS_DIR, target);
      if (!fullPath.startsWith(BACKUPS_DIR + path.sep)) {
        res.status(400).json({ error: 'Invalid backup path.' });
        return;
      }
      if (fs.existsSync(fullPath)) fs.unlinkSync(fullPath);
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.get('/api/config/history', requireAuth, requireCapability('editConfig'), async (_req, res) => {
    try {
      const state = store.get();
      if (!Array.isArray(state.smbConfHistory) || state.smbConfHistory.length === 0) {
        recordSmbConfRevision(store, state.smbConf || '', 'system', 'Initial snapshot');
        store.save();
      }
      res.json({ revisions: state.smbConfHistory || [] });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/config/history/:id/restore', requireAuth, requireCapability('editConfig'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const revId = String(aReq.params.id || '').trim();
      const state = store.get();
      const rev = (state.smbConfHistory || []).find((r) => r.id === revId);
      if (!rev) {
        res.status(404).json({ error: 'Revision not found.' });
        return;
      }
      if (deps.applySmbConfUpdate) {
        const applied = await deps.applySmbConfUpdate(rev.content, aReq.auth!.username);
        if (!applied.ok) {
          res.status(502).json({ error: applied.error || 'Failed to restore smb.conf.' });
          return;
        }
      } else {
        state.smbConf = rev.content;
        recordSmbConfRevision(store, rev.content, aReq.auth!.username, `Restored ${rev.id}`);
        store.save();
      }
      res.json({ ok: true, restoredId: revId });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- Security: Password Policy, PSOs, Delegation, Keytabs, Lifecycle ----------------

  app.get('/api/security/password-policy', requireAuth, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        res.json({ mode: system.mode, settings: ensureSimPasswordSettings(store) });
        return;
      }
      const creds = getDnsCredentialsFromRequest(req as unknown as AuthedReq, system);
      const exec = await runSambaToolAuth(['domain', 'passwordsettings', 'show'], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to read password settings.' });
        return;
      }
      res.json({ mode: system.mode, settings: parsePasswordSettings(exec.stdout) });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.put('/api/security/password-policy', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const b = aReq.body || {};
      const next: DomainPasswordSettings = {
        complexity: b.complexity === 'off' ? 'off' : 'on',
        storePlaintext: b.storePlaintext === 'on' ? 'on' : 'off',
        historyLength: Math.max(0, Math.min(24, Math.round(Number(b.historyLength ?? 24)))),
        minPwdLength: Math.max(0, Math.min(14, Math.round(Number(b.minPwdLength ?? 8)))),
        minPwdAgeDays: Math.max(0, Math.min(998, Math.round(Number(b.minPwdAgeDays ?? 1)))),
        maxPwdAgeDays: Math.max(0, Math.min(999, Math.round(Number(b.maxPwdAgeDays ?? 90)))),
        accountLockoutDurationMins: Math.max(0, Math.min(99999, Math.round(Number(b.accountLockoutDurationMins ?? 30)))),
        accountLockoutThreshold: Math.max(0, Math.min(999, Math.round(Number(b.accountLockoutThreshold ?? 5)))),
        resetAccountLockoutMins: Math.max(0, Math.min(99999, Math.round(Number(b.resetAccountLockoutMins ?? 15)))),
      };
      if (system.mode === 'simulator') {
        store.get().simPasswordSettings = next;
        store.save();
        res.json({ ok: true, settings: next });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const args = [
        'domain',
        'passwordsettings',
        'set',
        `--complexity=${next.complexity}`,
        `--store-plaintext=${next.storePlaintext}`,
        `--history-length=${next.historyLength}`,
        `--min-pwd-length=${next.minPwdLength}`,
        `--min-pwd-age=${next.minPwdAgeDays}`,
        `--max-pwd-age=${next.maxPwdAgeDays}`,
        `--account-lockout-duration=${next.accountLockoutDurationMins}`,
        `--account-lockout-threshold=${next.accountLockoutThreshold}`,
        `--reset-account-lockout-after=${next.resetAccountLockoutMins}`,
      ];
      const exec = await runSambaToolAuth(args, creds);
      store.appendAudit({
        actor: aReq.auth!.username,
        actorType: aReq.auth!.accountType,
        category: 'domain',
        summary: exec.exitCode === 0 ? 'Updated domain password & lockout policy' : 'Failed to update password policy',
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 500),
        stderr: exec.stderr.slice(0, 500),
      });
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to update password policy.' });
        return;
      }
      res.json({ ok: true, settings: next });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.get('/api/security/psos', requireAuth, async (req, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        res.json({ mode: system.mode, psos: ensureSimPsos(store) });
        return;
      }
      const creds = getDnsCredentialsFromRequest(req as unknown as AuthedReq, system);
      const exec = await runSambaToolAuth(['domain', 'passwordsettings', 'pso', 'list'], creds);
      const names = exec.exitCode === 0 ? exec.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean) : [];
      res.json({
        mode: system.mode,
        psos: names.map((name) => ({
          name,
          precedence: 10,
          minPwdLength: 12,
          historyLength: 24,
          complexity: 'on',
          minPwdAgeDays: 1,
          maxPwdAgeDays: 90,
          accountLockoutThreshold: 5,
          accountLockoutDurationMins: 30,
          appliesTo: [],
        })),
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/security/psos', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const b = aReq.body || {};
      const name = String(b.name || '').trim();
      if (!isValidPsoName(name)) {
        res.status(400).json({ error: 'Invalid PSO name.' });
        return;
      }
      const pso = {
        name,
        precedence: Math.max(1, Math.min(9999, Math.round(Number(b.precedence ?? 10)))),
        minPwdLength: Math.max(0, Math.min(24, Math.round(Number(b.minPwdLength ?? 14)))),
        historyLength: Math.max(0, Math.min(24, Math.round(Number(b.historyLength ?? 24)))),
        complexity: b.complexity === 'off' ? ('off' as const) : ('on' as const),
        minPwdAgeDays: Math.max(0, Math.min(998, Math.round(Number(b.minPwdAgeDays ?? 1)))),
        maxPwdAgeDays: Math.max(0, Math.min(999, Math.round(Number(b.maxPwdAgeDays ?? 60)))),
        accountLockoutThreshold: Math.max(0, Math.min(999, Math.round(Number(b.accountLockoutThreshold ?? 3)))),
        accountLockoutDurationMins: Math.max(0, Math.min(99999, Math.round(Number(b.accountLockoutDurationMins ?? 60)))),
        appliesTo: [] as string[],
      };
      if (system.mode === 'simulator') {
        const list = ensureSimPsos(store);
        list.push(pso);
        store.save();
        res.status(201).json({ ok: true, pso });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(
        [
          'domain',
          'passwordsettings',
          'pso',
          'create',
          name,
          String(pso.precedence),
          `--min-pwd-length=${pso.minPwdLength}`,
          `--history-length=${pso.historyLength}`,
          `--complexity=${pso.complexity}`,
          `--min-pwd-age=${pso.minPwdAgeDays}`,
          `--max-pwd-age=${pso.maxPwdAgeDays}`,
          `--account-lockout-threshold=${pso.accountLockoutThreshold}`,
          `--account-lockout-duration=${pso.accountLockoutDurationMins}`,
        ],
        creds
      );
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to create PSO.' });
        return;
      }
      res.status(201).json({ ok: true, pso });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.delete('/api/security/psos/:name', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const name = String(aReq.params.name || '').trim();
      if (!isValidPsoName(name)) {
        res.status(400).json({ error: 'Invalid PSO name.' });
        return;
      }
      if (system.mode === 'simulator') {
        const state = store.get();
        state.simPsos = ensureSimPsos(store).filter((p) => p.name.toLowerCase() !== name.toLowerCase());
        store.save();
        res.json({ ok: true });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['domain', 'passwordsettings', 'pso', 'delete', name], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to delete PSO.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/security/psos/:name/apply', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const name = String(aReq.params.name || '').trim();
      const target = String(aReq.body?.target || '').trim();
      const action = aReq.body?.action === 'unapply' ? 'unapply' : 'apply';
      if (!isValidPsoName(name) || !isValidSamAccount(target)) {
        res.status(400).json({ error: 'Provide a valid PSO name and user/group name.' });
        return;
      }
      if (system.mode === 'simulator') {
        const pso = ensureSimPsos(store).find((p) => p.name.toLowerCase() === name.toLowerCase());
        if (!pso) {
          res.status(404).json({ error: 'PSO not found.' });
          return;
        }
        if (action === 'apply' && !pso.appliesTo.includes(target)) pso.appliesTo.push(target);
        if (action === 'unapply') pso.appliesTo = pso.appliesTo.filter((t) => t !== target);
        store.save();
        res.json({ ok: true, pso });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['domain', 'passwordsettings', 'pso', action, name, target], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || `Failed to ${action} PSO.` });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.get('/api/security/delegation/:account', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const account = String(aReq.params.account || '').trim();
      if (!isValidSamAccount(account)) {
        res.status(400).json({ error: 'Invalid account name.' });
        return;
      }
      if (system.mode === 'simulator') {
        const state = store.get();
        if (!state.simDelegations) state.simDelegations = {};
        const info = state.simDelegations[account.toLowerCase()] || {
          account,
          anyService: false,
          anyProtocol: false,
          services: [],
        };
        res.json({ mode: system.mode, info });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      const exec = await runSambaToolAuth(['delegation', 'show', account], creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to read delegation settings.' });
        return;
      }
      res.json({ mode: system.mode, info: parseDelegationOutput(account, exec.stdout) });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/security/delegation/:account', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const account = String(aReq.params.account || '').trim();
      const action = String(aReq.body?.action || '').trim();
      const spn = String(aReq.body?.spn || '').trim();
      if (!isValidSamAccount(account)) {
        res.status(400).json({ error: 'Invalid account name.' });
        return;
      }
      if ((action === 'add-service' || action === 'del-service') && !isValidSpn(spn)) {
        res.status(400).json({ error: 'Provide a valid SPN for delegation.' });
        return;
      }
      if (system.mode === 'simulator') {
        const state = store.get();
        if (!state.simDelegations) state.simDelegations = {};
        const key = account.toLowerCase();
        const info = (state.simDelegations[key] ||= { account, anyService: false, anyProtocol: false, services: [] });
        if (action === 'any-on') info.anyService = true;
        else if (action === 'any-off') info.anyService = false;
        else if (action === 'add-service' && !info.services.includes(spn)) info.services.push(spn);
        else if (action === 'del-service') info.services = info.services.filter((s) => s !== spn);
        store.save();
        res.json({ ok: true, info });
        return;
      }
      const creds = getDnsCredentialsFromRequest(aReq, system);
      let args: string[] | null = null;
      if (action === 'any-on') args = ['delegation', 'for-any-service', account, 'on'];
      else if (action === 'any-off') args = ['delegation', 'for-any-service', account, 'off'];
      else if (action === 'add-service') args = ['delegation', 'add-service', account, spn];
      else if (action === 'del-service') args = ['delegation', 'del-service', account, spn];
      if (!args) {
        res.status(400).json({ error: 'Unsupported delegation action.' });
        return;
      }
      const exec = await runSambaToolAuth(args, creds);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to update delegation.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/security/keytab/export', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    let tmpFile: string | null = null;
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const principal = String(aReq.body?.principal || '').trim();
      if (!principal || (!isValidSpn(principal) && !isValidSamAccount(principal))) {
        res.status(400).json({ error: 'Provide a valid SPN or account principal.' });
        return;
      }
      if (system.mode === 'simulator') {
        const fakeContent = Buffer.from(`SIMULATOR_KEYTAB:${principal}:${new Date().toISOString()}\n`).toString('base64');
        res.json({
          ok: true,
          filename: `${principal.replace(/[^A-Za-z0-9._-]/g, '_')}.keytab`,
          contentBase64: fakeContent,
          note: 'Simulated keytab preview — in live mode this downloads a real Kerberos keytab exported via samba-tool.',
        });
        return;
      }
      tmpFile = path.join(os.tmpdir(), `samba-console-${crypto.randomBytes(6).toString('hex')}.keytab`);
      const exec = await runSambaToolAuth(
        ['domain', 'exportkeytab', tmpFile, `--principal=${principal}`],
        null,
        { appendAuth: false }
      );
      if (exec.exitCode !== 0 || !fs.existsSync(tmpFile)) {
        res.status(502).json({ error: exec.stderr || 'Failed to export keytab.' });
        return;
      }
      const data = fs.readFileSync(tmpFile);
      store.appendAudit({
        actor: aReq.auth!.username,
        actorType: aReq.auth!.accountType,
        category: 'domain',
        summary: `Exported Kerberos keytab for principal "${principal}"`,
        command: `samba-tool domain exportkeytab <tmpfile> --principal=${principal}`,
        mode: system.mode,
        exitCode: 0,
        durationMs: exec.durationMs,
        stdout: `Exported ${data.length} bytes`,
        stderr: '',
      });
      res.json({
        ok: true,
        filename: `${principal.replace(/[^A-Za-z0-9._-]/g, '_')}.keytab`,
        contentBase64: data.toString('base64'),
      });
    } catch (err) {
      sendError(res, err, 500);
    } finally {
      if (tmpFile) {
        try {
          fs.unlinkSync(tmpFile);
        } catch {
          // ignore
        }
      }
    }
  });

  app.get('/api/security/lifecycle', requireAuth, async (_req, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        const sim = store.get().simDomainLevel || {
          domainLevel: '2008_R2',
          forestLevel: '2008_R2',
          lowestDcLevel: '2016',
        };
        res.json({
          mode: system.mode,
          role: system.role,
          realm: system.realm,
          domainLevel: sim.domainLevel,
          forestLevel: sim.forestLevel,
          lowestDcLevel: sim.lowestDcLevel || sim.domainLevel,
          availableLevels: AVAILABLE_LEVELS,
        });
        return;
      }
      if (system.role !== 'ad_dc') {
        res.json({
          mode: system.mode,
          role: system.role,
          realm: system.realm,
          domainLevel: 'Member Server',
          forestLevel: 'Member Server',
          availableLevels: AVAILABLE_LEVELS,
        });
        return;
      }
      const exec = await runSambaToolAuth(['domain', 'level', 'show'], null, { appendAuth: false });
      const parsed =
        exec.exitCode === 0
          ? parseDomainLevelOutput(exec.stdout)
          : { domainLevel: 'Unknown', forestLevel: 'Unknown', lowestDcLevel: 'Unknown' };
      res.json({
        mode: system.mode,
        role: system.role,
        realm: system.realm,
        domainLevel: parsed.domainLevel,
        forestLevel: parsed.forestLevel,
        lowestDcLevel: parsed.lowestDcLevel,
        availableLevels: AVAILABLE_LEVELS,
        rawOutput: exec.stdout.trim(),
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/security/lifecycle/raise-level', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const domainLevel = String(aReq.body?.domainLevel || '').trim();
      const forestLevel = String(aReq.body?.forestLevel || '').trim();
      if (!isValidDomainLevel(domainLevel)) {
        res.status(400).json({ error: 'Invalid domain functional level.' });
        return;
      }
      if (forestLevel && !isValidDomainLevel(forestLevel)) {
        res.status(400).json({ error: 'Invalid forest functional level.' });
        return;
      }
      if (system.mode === 'simulator') {
        const current = store.get().simDomainLevel || {
          domainLevel: '2008_R2',
          forestLevel: '2008_R2',
          lowestDcLevel: '2016',
        };
        const lowest = current.lowestDcLevel || current.domainLevel;
        const cmp = compareDomainLevels(domainLevel, lowest);
        if (cmp !== null && cmp > 0) {
          res.status(400).json({
            error: `Cannot raise domain level to ${domainLevel} because the lowest DC functional level is ${lowest}. Update "ad dc functional level = ${domainLevel}" in smb.conf and restart Samba on every DC first.`,
          });
          return;
        }
        store.get().simDomainLevel = {
          domainLevel,
          forestLevel: forestLevel || domainLevel,
          lowestDcLevel: lowest,
        };
        store.save();
        res.json({ ok: true, domainLevel, forestLevel: forestLevel || domainLevel });
        return;
      }
      const args = ['domain', 'level', 'raise', `--domain-level=${domainLevel}`];
      if (forestLevel) args.push(`--forest-level=${forestLevel}`);
      const exec = await runSambaToolAuth(args, null, { appendAuth: false });
      if (exec.exitCode !== 0) {
        const cleaned = cleanSambaError(exec.stderr || exec.stdout, 'Failed to raise functional level.');
        if (/lowest function level of a dc/i.test(cleaned)) {
          res.status(409).json({
            error: `${cleaned} Set "ad dc functional level = ${domainLevel}" under [global] in smb.conf and restart Samba on every Domain Controller first (and run schema upgrade / functionalprep on the FSMO holder if moving from 2008_R2 to 2012+/2016).`,
          });
          return;
        }
        res.status(502).json({ error: cleaned });
        return;
      }
      res.json({ ok: true, domainLevel, forestLevel: forestLevel || domainLevel });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/security/lifecycle/leave', requireAuth, requireCapability('manageDomain'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      if (system.role !== 'member') {
        res.status(400).json({ error: 'Domain leave only applies to domain member servers.' });
        return;
      }
      if (system.mode === 'simulator') {
        store.resetToStandalone();
        res.json({ ok: true });
        return;
      }
      const exec = await runAllowlistedBinary('net', ['ads', 'leave', '-P']);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to leave Active Directory domain.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  // ---------------- Local Samba Users (Standalone / Member) ----------------

  app.get('/api/local-users', requireAuth, requireCapability('manageUsers'), async (_req, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.mode === 'simulator') {
        res.json({ mode: system.mode, users: ensureSimLocalUsers(store) });
        return;
      }
      const exec = await runAllowlistedBinary('pdbedit', ['-L', '-w']);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to list local Samba users via pdbedit.' });
        return;
      }
      res.json({ mode: system.mode, users: parseLocalPdbeditList(exec.stdout) });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.post('/api/local-users', requireAuth, requireCapability('manageUsers'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const username = String(aReq.body?.username || '').trim();
      const password = String(aReq.body?.password || '');
      const fullName = String(aReq.body?.fullName || '').trim().slice(0, 120);
      if (!isValidSafeUsername(username)) {
        res.status(400).json({ error: 'Enter a valid local username.' });
        return;
      }
      if (password.length < 6) {
        res.status(400).json({ error: 'Password must be at least 6 characters.' });
        return;
      }
      if (system.mode === 'simulator') {
        const list = ensureSimLocalUsers(store);
        if (list.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
          res.status(409).json({ error: `User "${username}" already exists.` });
          return;
        }
        list.push({
          username,
          uid: 1000 + list.length + 1,
          fullName: fullName || username,
          homeDir: `/home/${username}`,
          enabled: true,
          passwordLastSet: new Date().toISOString(),
          flags: '[U]',
        });
        store.save();
        res.status(201).json({ ok: true });
        return;
      }
      const exec = await setLocalSambaPassword(username, password, true);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to create local Samba user (Unix user must exist).' });
        return;
      }
      res.status(201).json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.put('/api/local-users/:username', requireAuth, requireCapability('manageUsers'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const username = String(aReq.params.username || '').trim();
      if (!isValidSafeUsername(username)) {
        res.status(400).json({ error: 'Invalid username.' });
        return;
      }
      const action = String(aReq.body?.action || '').trim();
      if (system.mode === 'simulator') {
        const user = ensureSimLocalUsers(store).find((u) => u.username.toLowerCase() === username.toLowerCase());
        if (!user) {
          res.status(404).json({ error: 'User not found.' });
          return;
        }
        if (action === 'enable') {
          user.enabled = true;
          user.flags = '[U]';
        } else if (action === 'disable') {
          user.enabled = false;
          user.flags = '[UD]';
        } else if (action === 'password') {
          user.passwordLastSet = new Date().toISOString();
        }
        store.save();
        res.json({ ok: true, user });
        return;
      }
      if (action === 'enable') {
        const exec = await runAllowlistedBinary('smbpasswd', ['-e', username]);
        if (exec.exitCode !== 0) {
          res.status(502).json({ error: exec.stderr || 'Failed to enable user.' });
          return;
        }
      } else if (action === 'disable') {
        const exec = await runAllowlistedBinary('smbpasswd', ['-d', username]);
        if (exec.exitCode !== 0) {
          res.status(502).json({ error: exec.stderr || 'Failed to disable user.' });
          return;
        }
      } else if (action === 'password') {
        const password = String(aReq.body?.password || '');
        if (password.length < 6) {
          res.status(400).json({ error: 'Password must be at least 6 characters.' });
          return;
        }
        const exec = await setLocalSambaPassword(username, password, false);
        if (exec.exitCode !== 0) {
          res.status(502).json({ error: exec.stderr || 'Failed to reset password.' });
          return;
        }
      } else {
        res.status(400).json({ error: 'Unsupported action.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });

  app.delete('/api/local-users/:username', requireAuth, requireCapability('manageUsers'), async (req, res) => {
    try {
      const aReq = req as unknown as AuthedReq;
      const system = await inspectSystemStatus();
      const username = String(aReq.params.username || '').trim();
      if (!isValidSafeUsername(username)) {
        res.status(400).json({ error: 'Invalid username.' });
        return;
      }
      if (system.mode === 'simulator') {
        const state = store.get();
        state.simLocalUsers = ensureSimLocalUsers(store).filter((u) => u.username.toLowerCase() !== username.toLowerCase());
        store.save();
        res.json({ ok: true });
        return;
      }
      const exec = await runAllowlistedBinary('smbpasswd', ['-x', username]);
      if (exec.exitCode !== 0) {
        res.status(502).json({ error: exec.stderr || 'Failed to remove local Samba user.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  });
}
