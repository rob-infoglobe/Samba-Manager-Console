import { spawn } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import type { AppUpdateChannel, AppUpdateCheckResult, AppUpdateInstallStatus } from '../src/types.ts';

export const DEFAULT_GITHUB_REPO = 'rob-infoglobe/Samba-Manager-Console';
export const DEFAULT_GITHUB_URL = `https://github.com/${DEFAULT_GITHUB_REPO}`;
export const DEFAULT_GITHUB_REF = 'main';
export const DEFAULT_GITHUB_CHANNEL: AppUpdateChannel = 'branch';

const REPO_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const REF_RE = /^[A-Za-z0-9._/-]{1,64}$/;
const SHA_RE = /^[0-9a-f]{7,40}$/i;
const SEMVER_TAG_RE = /^v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?$/i;
const VERSION_LABEL_RE = /^[A-Za-z0-9._+-]{1,64}$/;

const UPDATE_STATUS_FILE = process.env.SAMBA_UPDATE_STATUS_FILE || '/var/lib/samba-console/update-status.json';
const UPDATE_LOG_FILE = process.env.SAMBA_UPDATE_LOG_FILE || '/var/log/samba-console-update.log';
const DEPLOY_COMMIT_FILE = path.resolve(process.cwd(), '.deploy-commit');
const DEPLOY_META_FILE = path.resolve(process.cwd(), '.deploy-meta.json');

interface CachedCheck {
  key: string;
  expiresAt: number;
  value: AppUpdateCheckResult;
}

let cachedCheck: CachedCheck | null = null;
let simulatedInstallStatus: AppUpdateInstallStatus = {
  state: 'idle',
  startedAt: null,
  finishedAt: null,
  targetRef: null,
  targetLabel: null,
  message: null,
  logTail: null,
  mode: 'simulator',
};

export function getConfiguredGithubRepo(): string {
  const raw = (process.env.GITHUB_REPO || '').trim();
  if (raw && REPO_RE.test(raw)) return raw;
  return DEFAULT_GITHUB_REPO;
}

export function getConfiguredGithubRef(): string {
  const raw = (process.env.GITHUB_REF || '').trim();
  if (raw && REF_RE.test(raw) && !raw.includes('..') && !raw.startsWith('/')) return raw;
  return DEFAULT_GITHUB_REF;
}

export function isValidGithubRef(ref: string): boolean {
  return REF_RE.test(ref) && !ref.includes('..') && !ref.startsWith('/') && !ref.endsWith('/');
}

export function isValidGithubRepo(repo: string): boolean {
  return REPO_RE.test(repo) && !repo.includes('..');
}

export function parseAndValidateGithubUrl(
  raw: string
): { ok: true; repo: string; url: string } | { ok: false; error: string } {
  const trimmed = (raw || '').trim();
  if (!trimmed) {
    return { ok: false, error: 'GitHub repository URL is required.' };
  }
  if (trimmed.includes('..') || trimmed.includes('\\')) {
    return { ok: false, error: 'Repository URL contains invalid path segments.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Enter a valid https://github.com/<owner>/<repository> URL.' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'Repository URL must use https://.' };
  }
  if (parsed.hostname.toLowerCase() !== 'github.com') {
    return { ok: false, error: 'Repository URL must point to github.com.' };
  }
  if (parsed.port || parsed.username || parsed.password || parsed.search || parsed.hash) {
    return { ok: false, error: 'Repository URL must not include credentials, ports, query strings, or fragments.' };
  }
  const match = parsed.pathname.match(/^\/([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?\/?$/);
  if (!match) {
    return { ok: false, error: 'Use the format https://github.com/<owner>/<repository>.' };
  }
  const owner = match[1];
  const name = match[2];
  if (owner === '.' || owner === '..' || name === '.' || name === '..' || owner.includes('..') || name.includes('..')) {
    return { ok: false, error: 'Repository URL contains invalid path segments.' };
  }
  const repo = `${owner}/${name}`;
  return { ok: true, repo, url: `https://github.com/${repo}` };
}

export function clearUpdateCheckCache(): void {
  cachedCheck = null;
}

function isSemverTag(value: string): boolean {
  return SEMVER_TAG_RE.test(value.trim());
}

function commitsMatch(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false;
  const na = a.trim().toLowerCase();
  const nb = b.trim().toLowerCase();
  if (na.length < 7 || nb.length < 7) return false;
  return na === nb || na.startsWith(nb) || nb.startsWith(na);
}

function readGitTagForCommit(commitSha: string): string | null {
  try {
    const gitDir = path.resolve(process.cwd(), '.git');
    if (!fs.existsSync(gitDir)) return null;
    const matches: string[] = [];

    const tagsDir = path.join(gitDir, 'refs', 'tags');
    if (fs.existsSync(tagsDir)) {
      const entries = fs.readdirSync(tagsDir);
      for (const entry of entries) {
        try {
          const full = path.join(tagsDir, entry);
          if (!fs.statSync(full).isFile()) continue;
          const sha = fs.readFileSync(full, 'utf8').trim().toLowerCase();
          if (commitsMatch(sha, commitSha)) matches.push(entry);
        } catch {
          // ignore unreadable tag file
        }
      }
    }

    const packedRefsPath = path.join(gitDir, 'packed-refs');
    if (fs.existsSync(packedRefsPath)) {
      const lines = fs.readFileSync(packedRefsPath, 'utf8').split(/\r?\n/);
      for (const line of lines) {
        if (!line || line.startsWith('#') || line.startsWith('^')) continue;
        const m = line.match(/^([0-9a-f]{40})\s+refs\/tags\/([^\s]+)$/i);
        if (m && commitsMatch(m[1], commitSha)) {
          matches.push(m[2]);
        }
      }
    }

    if (matches.length === 0) return null;
    matches.sort((a, b) => compareSemver(b, a));
    return matches[0];
  } catch {
    return null;
  }
}

export function readLocalAppVersion(): {
  version: string;
  commitSha: string | null;
  deployedRef: string | null;
  installedAt: string | null;
  versionSource: 'deploy-meta' | 'git-tag' | 'package';
} {
  let version = '0.0.0';
  let versionSource: 'deploy-meta' | 'git-tag' | 'package' = 'package';
  try {
    const pkgRaw = fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8');
    const pkg = JSON.parse(pkgRaw) as { version?: string };
    if (typeof pkg.version === 'string' && pkg.version.trim()) {
      version = pkg.version.trim();
    }
  } catch {
    // ignore missing package.json
  }

  let commitSha: string | null = null;
  let deployedRef: string | null = null;
  let installedAt: string | null = null;

  try {
    if (fs.existsSync(DEPLOY_META_FILE)) {
      const meta = JSON.parse(fs.readFileSync(DEPLOY_META_FILE, 'utf8')) as {
        commit?: string;
        installedAt?: string;
        ref?: string;
        version?: string;
        tag?: string;
      };
      if (meta.commit && SHA_RE.test(meta.commit.trim())) {
        commitSha = meta.commit.trim().toLowerCase();
      }
      if (typeof meta.ref === 'string' && meta.ref.trim()) {
        deployedRef = meta.ref.trim();
      }
      if (typeof meta.installedAt === 'string' && meta.installedAt.trim()) {
        installedAt = meta.installedAt.trim();
      }
      const metaVersion = (typeof meta.version === 'string' && meta.version.trim())
        || (typeof meta.tag === 'string' && meta.tag.trim())
        || '';
      if (metaVersion && metaVersion !== '0.0.0') {
        version = metaVersion;
        versionSource = 'deploy-meta';
      } else if (deployedRef && isSemverTag(deployedRef)) {
        version = deployedRef;
        versionSource = 'deploy-meta';
      }
    }
  } catch {
    // ignore malformed deploy meta
  }

  if (!commitSha) {
    try {
      if (fs.existsSync(DEPLOY_COMMIT_FILE)) {
        const raw = fs.readFileSync(DEPLOY_COMMIT_FILE, 'utf8').trim();
        if (SHA_RE.test(raw)) commitSha = raw.toLowerCase();
      }
    } catch {
      // ignore
    }
  }

  if (!commitSha) {
    try {
      const gitHeadPath = path.resolve(process.cwd(), '.git/HEAD');
      if (fs.existsSync(gitHeadPath)) {
        const headContent = fs.readFileSync(gitHeadPath, 'utf8').trim();
        if (SHA_RE.test(headContent)) {
          commitSha = headContent.toLowerCase();
        } else if (headContent.startsWith('ref: ')) {
          const refRel = headContent.slice(5).trim();
          const refPath = path.resolve(process.cwd(), '.git', refRel);
          if (refPath.startsWith(path.resolve(process.cwd(), '.git') + path.sep) && fs.existsSync(refPath)) {
            const refSha = fs.readFileSync(refPath, 'utf8').trim();
            if (SHA_RE.test(refSha)) commitSha = refSha.toLowerCase();
          }
        }
      }
    } catch {
      // ignore git read errors
    }
  }

  if (commitSha && versionSource === 'package') {
    const gitTag = readGitTagForCommit(commitSha);
    if (gitTag) {
      version = gitTag;
      versionSource = 'git-tag';
    }
  }

  return { version, commitSha, deployedRef, installedAt, versionSource };
}

function compareSemver(a: string, b: string): number {
  const norm = (s: string) =>
    s
      .trim()
      .replace(/^v/i, '')
      .split('-')[0]
      .split('.')
      .map((p) => {
        const n = parseInt(p, 10);
        return Number.isFinite(n) ? n : 0;
      });
  const pa = norm(a);
  const pb = norm(b);
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i += 1) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da > db) return 1;
    if (da < db) return -1;
  }
  return 0;
}

function fetchGithubJson<T>(apiPath: string, timeoutMs = 8000): Promise<{ status: number; data: T | null }> {
  return new Promise((resolve, reject) => {
    // Strictly pinned to api.github.com over HTTPS (prevents SSRF)
    const req = https.request(
      {
        hostname: 'api.github.com',
        port: 443,
        path: apiPath,
        method: 'GET',
        timeout: timeoutMs,
        headers: {
          Accept: 'application/vnd.github+json',
          'User-Agent': 'Samba-Manager-Console',
          'X-GitHub-Api-Version': '2022-11-28',
        },
      },
      (resp) => {
        const chunks: Buffer[] = [];
        let total = 0;
        resp.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total > 2 * 1024 * 1024) {
            req.destroy(new Error('GitHub API response exceeded size limit.'));
            return;
          }
          chunks.push(chunk);
        });
        resp.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const status = resp.statusCode || 502;
          try {
            const data = text ? (JSON.parse(text) as T) : null;
            resolve({ status, data });
          } catch {
            resolve({ status, data: null });
          }
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error('GitHub update check timed out.')));
    req.on('error', reject);
    req.end();
  });
}

function isLiveInstallHost(): boolean {
  try {
    return (
      process.platform === 'linux' &&
      fs.existsSync('/opt/samba-console') &&
      fs.existsSync('/etc/systemd/system/samba-console.service')
    );
  } catch {
    return false;
  }
}

interface GithubTagEntry {
  name?: string;
  commit?: { sha?: string };
}

interface GithubReleaseEntry {
  tag_name?: string;
  name?: string;
  body?: string;
  html_url?: string;
  published_at?: string;
  target_commitish?: string;
}

async function fetchReleaseAndTagsMeta(repo: string): Promise<{
  release: GithubReleaseEntry | null;
  tags: Array<{ name: string; sha: string }>;
  latestTag: string | null;
  latestTagCommit: string | null;
}> {
  const [releaseResp, tagsResp] = await Promise.all([
    fetchGithubJson<GithubReleaseEntry>(`/repos/${repo}/releases/latest`).catch(() => ({ status: 0, data: null })),
    fetchGithubJson<GithubTagEntry[]>(`/repos/${repo}/tags?per_page=20`).catch(() => ({ status: 0, data: null })),
  ]);

  const release = releaseResp.status === 200 && releaseResp.data?.tag_name ? releaseResp.data : null;
  const tags: Array<{ name: string; sha: string }> = [];
  if (tagsResp.status === 200 && Array.isArray(tagsResp.data)) {
    for (const t of tagsResp.data) {
      if (typeof t.name === 'string' && t.name.trim() && typeof t.commit?.sha === 'string' && SHA_RE.test(t.commit.sha)) {
        tags.push({ name: t.name.trim(), sha: t.commit.sha.trim().toLowerCase() });
      }
    }
  }

  const semverTags = tags.filter((t) => isSemverTag(t.name)).sort((a, b) => compareSemver(b.name, a.name));
  const releaseTagName = release?.tag_name?.trim() || null;
  const matchedReleaseTag = releaseTagName
    ? tags.find((t) => t.name.toLowerCase() === releaseTagName.toLowerCase()) || null
    : null;

  let latestTag: string | null = null;
  let latestTagCommit: string | null = null;
  if (semverTags.length > 0 && releaseTagName) {
    if (compareSemver(semverTags[0].name, releaseTagName) > 0) {
      latestTag = semverTags[0].name;
      latestTagCommit = semverTags[0].sha;
    } else {
      latestTag = releaseTagName;
      latestTagCommit = matchedReleaseTag?.sha || null;
    }
  } else if (semverTags.length > 0) {
    latestTag = semverTags[0].name;
    latestTagCommit = semverTags[0].sha;
  } else if (releaseTagName) {
    latestTag = releaseTagName;
    latestTagCommit = matchedReleaseTag?.sha || null;
  }

  return { release, tags, latestTag, latestTagCommit };
}

export async function checkGithubForUpdates(
  options: { force?: boolean; ref?: string; repo?: string; channel?: AppUpdateChannel } = {}
): Promise<AppUpdateCheckResult> {
  const repo = options.repo && isValidGithubRepo(options.repo) ? options.repo : getConfiguredGithubRepo();
  const ref = options.ref && isValidGithubRef(options.ref) ? options.ref : getConfiguredGithubRef();
  const channel: AppUpdateChannel = options.channel === 'release' ? 'release' : DEFAULT_GITHUB_CHANNEL;
  const cacheKey = `${repo}@${ref}:${channel}`;
  const now = Date.now();
  if (!options.force && cachedCheck && cachedCheck.key === cacheKey && cachedCheck.expiresAt > now) {
    return cachedCheck.value;
  }

  const local = readLocalAppVersion();
  const liveHost = isLiveInstallHost();
  const checkedAt = new Date().toISOString();

  const base: AppUpdateCheckResult = {
    repo,
    ref,
    channel,
    currentVersion: local.version,
    currentCommit: local.commitSha,
    currentRef: local.deployedRef,
    versionSource: local.versionSource,
    installedAt: local.installedAt,
    latestVersion: null,
    latestTag: null,
    latestTagCommit: null,
    latestCommit: null,
    latestPublishedAt: null,
    releaseNotes: null,
    releaseUrl: `https://github.com/${repo}`,
    updateAvailable: false,
    source: 'commit',
    checkedAt,
    isLiveHost: liveHost,
    installStatus: readUpdateInstallStatus(),
  };

  try {
    if (channel === 'release') {
      const meta = await fetchReleaseAndTagsMeta(repo);
      if (meta.release?.tag_name) {
        const latestTag = meta.release.tag_name.trim();
        let releaseCommit =
          meta.tags.find((t) => t.name.toLowerCase() === latestTag.toLowerCase())?.sha || null;
        if (!releaseCommit) {
          const tagCommitResp = await fetchGithubJson<{ sha?: string }>(
            `/repos/${repo}/commits/${encodeURIComponent(latestTag)}`
          ).catch(() => ({ status: 0, data: null }));
          if (tagCommitResp.status === 200 && tagCommitResp.data?.sha && SHA_RE.test(tagCommitResp.data.sha)) {
            releaseCommit = tagCommitResp.data.sha.trim().toLowerCase();
          }
        }

        const matchedLocalTag =
          local.commitSha && local.versionSource === 'package'
            ? meta.tags.find((t) => commitsMatch(t.sha, local.commitSha))?.name || null
            : null;
        const effectiveLocalVersion = matchedLocalTag || local.version;
        const effectiveVersionSource = matchedLocalTag ? 'git-tag' : local.versionSource;

        let updateAvailable: boolean;
        if (local.commitSha && releaseCommit) {
          updateAvailable = !commitsMatch(releaseCommit, local.commitSha);
        } else {
          updateAvailable = compareSemver(latestTag, effectiveLocalVersion) > 0;
        }

        const result: AppUpdateCheckResult = {
          ...base,
          currentVersion: effectiveLocalVersion,
          versionSource: effectiveVersionSource,
          source: 'release',
          latestVersion: latestTag,
          latestTag,
          latestTagCommit: releaseCommit,
          latestCommit: releaseCommit,
          latestPublishedAt: meta.release.published_at || null,
          releaseNotes: typeof meta.release.body === 'string' ? meta.release.body.slice(0, 2000) : null,
          releaseUrl:
            typeof meta.release.html_url === 'string' && meta.release.html_url.startsWith('https://github.com/')
              ? meta.release.html_url
              : `https://github.com/${repo}/releases/latest`,
          updateAvailable,
        };
        cachedCheck = { key: cacheKey, expiresAt: now + 60_000, value: result };
        return result;
      }
      // If no formal GitHub release exists, fall through to branch commit checking.
    }

    // Default ('branch' channel): always check the latest commit on the configured branch/ref
    // and attach latest tag/release metadata so updates don't stall waiting for a GitHub Release.
    const [commitResp, meta] = await Promise.all([
      fetchGithubJson<{
        sha?: string;
        html_url?: string;
        commit?: {
          message?: string;
          committer?: { date?: string };
        };
      }>(`/repos/${repo}/commits/${encodeURIComponent(ref)}`),
      fetchReleaseAndTagsMeta(repo),
    ]);

    if (commitResp.status === 200 && commitResp.data?.sha) {
      const latestSha = commitResp.data.sha.trim().toLowerCase();
      const shortLatest = latestSha.slice(0, 7);
      const localMatchesCommit = commitsMatch(latestSha, local.commitSha);
      const matchedLocalTag =
        local.commitSha && (local.versionSource === 'package' || local.version === '0.0.0')
          ? meta.tags.find((t) => commitsMatch(t.sha, local.commitSha))?.name || null
          : null;
      const effectiveLocalVersion = matchedLocalTag || local.version;
      const effectiveVersionSource = matchedLocalTag ? 'git-tag' : local.versionSource;

      const latestTagMatchesHead = Boolean(meta.latestTag && meta.latestTagCommit && commitsMatch(meta.latestTagCommit, latestSha));
      const latestVersionLabel = meta.latestTag
        ? latestTagMatchesHead
          ? meta.latestTag
          : `${meta.latestTag}+${shortLatest}`
        : shortLatest;

      const msg = commitResp.data.commit?.message || '';
      const result: AppUpdateCheckResult = {
        ...base,
        currentVersion: effectiveLocalVersion,
        versionSource: effectiveVersionSource,
        source: 'commit',
        latestCommit: latestSha,
        latestTag: meta.latestTag,
        latestTagCommit: meta.latestTagCommit,
        latestVersion: latestVersionLabel,
        latestPublishedAt: commitResp.data.commit?.committer?.date || null,
        releaseNotes: msg ? msg.slice(0, 1200) : (meta.release?.body ? meta.release.body.slice(0, 1200) : null),
        releaseUrl:
          typeof commitResp.data.html_url === 'string' && commitResp.data.html_url.startsWith('https://github.com/')
            ? commitResp.data.html_url
            : `https://github.com/${repo}/commits/${ref}`,
        updateAvailable: local.commitSha ? !localMatchesCommit : true,
      };
      cachedCheck = { key: cacheKey, expiresAt: now + 60_000, value: result };
      return result;
    }

    return {
      ...base,
      error: `GitHub API returned HTTP ${commitResp.status || 0}.`,
    };
  } catch (err) {
    return {
      ...base,
      error: err instanceof Error ? err.message : 'Unable to reach GitHub API.',
    };
  }
}

export function readUpdateInstallStatus(): AppUpdateInstallStatus {
  if (!isLiveInstallHost()) {
    return simulatedInstallStatus;
  }
  try {
    let status: AppUpdateInstallStatus = {
      state: 'idle',
      startedAt: null,
      finishedAt: null,
      targetRef: null,
      targetLabel: null,
      message: null,
      logTail: null,
      mode: 'live',
    };
    if (fs.existsSync(UPDATE_STATUS_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(UPDATE_STATUS_FILE, 'utf8')) as Partial<AppUpdateInstallStatus>;
      status = {
        ...status,
        ...parsed,
        mode: 'live',
      };
    }
    if (fs.existsSync(UPDATE_LOG_FILE)) {
      const raw = fs.readFileSync(UPDATE_LOG_FILE, 'utf8');
      const lines = raw.split(/\r?\n/);
      status.logTail = lines.slice(-25).join('\n').trim() || null;
    }
    return status;
  } catch {
    return {
      state: 'idle',
      startedAt: null,
      finishedAt: null,
      targetRef: null,
      targetLabel: null,
      message: null,
      logTail: null,
      mode: 'live',
    };
  }
}

function writeLiveStatus(status: AppUpdateInstallStatus): void {
  try {
    fs.mkdirSync(path.dirname(UPDATE_STATUS_FILE), { recursive: true });
    fs.writeFileSync(UPDATE_STATUS_FILE, JSON.stringify(status, null, 2), { mode: 0o600 });
  } catch {
    // ignore
  }
}

export function triggerSelfUpdate(options: {
  repo?: string;
  ref?: string;
  targetLabel?: string;
  versionLabel?: string | null;
  commitSha?: string | null;
  forceLiveMode: boolean;
}): AppUpdateInstallStatus {
  const repo = options.repo && isValidGithubRepo(options.repo) ? options.repo : getConfiguredGithubRepo();
  const ref = options.ref && isValidGithubRef(options.ref) ? options.ref : getConfiguredGithubRef();
  const commitSha = options.commitSha && SHA_RE.test(options.commitSha) ? options.commitSha.toLowerCase() : null;
  const rawVersion = options.versionLabel?.trim() || '';
  const versionLabel = rawVersion && VERSION_LABEL_RE.test(rawVersion) ? rawVersion : '';
  const startedAt = new Date().toISOString();
  const targetLabel = options.targetLabel || versionLabel || commitSha?.slice(0, 7) || ref;

  if (!options.forceLiveMode || !isLiveInstallHost()) {
    simulatedInstallStatus = {
      state: 'completed',
      startedAt,
      finishedAt: new Date().toISOString(),
      targetRef: ref,
      targetLabel,
      message: `Simulator dry-run: would run deploy/bootstrap.sh --repo ${repo} --ref ${ref} --non-interactive.`,
      logTail: `[simulator] Downloaded ${repo} (${ref})\n[simulator] Verified build and restarted samba-console.service`,
      mode: 'simulator',
    };
    return simulatedInstallStatus;
  }

  const bootstrapScript = path.resolve(process.cwd(), 'deploy/bootstrap.sh');
  if (!fs.existsSync(bootstrapScript)) {
    const failed: AppUpdateInstallStatus = {
      state: 'failed',
      startedAt,
      finishedAt: new Date().toISOString(),
      targetRef: ref,
      targetLabel,
      message: 'deploy/bootstrap.sh was not found on this host.',
      logTail: null,
      mode: 'live',
    };
    writeLiveStatus(failed);
    return failed;
  }

  const running: AppUpdateInstallStatus = {
    state: 'running',
    startedAt,
    finishedAt: null,
    targetRef: ref,
    targetLabel,
    message: `Installing update ${targetLabel} from ${repo}... Service will restart automatically when complete.`,
    logTail: null,
    mode: 'live',
  };
  writeLiveStatus(running);

  // Write standalone temp runner + copy of bootstrap.sh so overwriting /opt/samba-console/deploy
  // during install-ubuntu.sh never corrupts the running script, and multiline scripts are never
  // passed through systemd-run D-Bus argv.
  const runId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const tmpRunner = `/tmp/samba-console-updater-${runId}.sh`;
  const tmpBootstrap = `/tmp/samba-console-bootstrap-${runId}.sh`;

  try {
    fs.copyFileSync(bootstrapScript, tmpBootstrap);
    fs.chmodSync(tmpBootstrap, 0o700);
  } catch (err) {
    const failed: AppUpdateInstallStatus = {
      state: 'failed',
      startedAt,
      finishedAt: new Date().toISOString(),
      targetRef: ref,
      targetLabel,
      message: `Unable to stage bootstrap.sh in /tmp: ${err instanceof Error ? err.message : 'copy failed'}`,
      logTail: null,
      mode: 'live',
    };
    writeLiveStatus(failed);
    return failed;
  }

  const runnerScript = `#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
REPO="$1"
REF="$2"
COMMIT="$3"
STATUS_FILE="$4"
LOG_FILE="$5"
BOOTSTRAP_COPY="$6"
STARTED_AT="$7"
LABEL="$8"
SELF_SCRIPT="$9"
VERSION_LABEL="\${10:-}"

cleanup_updater() {
  rm -f "$BOOTSTRAP_COPY" "$SELF_SCRIPT" 2>/dev/null || true
}
trap cleanup_updater EXIT

mkdir -p "$(dirname "$STATUS_FILE")" "$(dirname "$LOG_FILE")"
: > "$LOG_FILE"

write_status() {
  local st="$1"
  local msg="$2"
  node --input-type=commonjs -e '
    const fs = require("fs");
    fs.writeFileSync(process.argv[1], JSON.stringify({
      state: process.argv[2],
      startedAt: process.argv[3],
      finishedAt: process.argv[2] === "running" ? null : new Date().toISOString(),
      targetRef: process.argv[4],
      targetLabel: process.argv[5],
      message: process.argv[6],
      mode: "live"
    }, null, 2));
  ' "$STATUS_FILE" "$st" "$STARTED_AT" "$REF" "$LABEL" "$msg"
}

# Allow the HTTP response to flush before install-ubuntu.sh stops samba-console.service
sleep 1

ARGS=(--repo "$REPO" --ref "$REF" --non-interactive)
if [[ -n "$COMMIT" ]]; then
  ARGS+=(--commit "$COMMIT")
fi
if [[ -n "$VERSION_LABEL" ]]; then
  export DEPLOY_VERSION="$VERSION_LABEL"
  if grep -q -- '--version)' "$BOOTSTRAP_COPY" 2>/dev/null; then
    ARGS+=(--version "$VERSION_LABEL")
  fi
fi

if bash "$BOOTSTRAP_COPY" "\${ARGS[@]}" >> "$LOG_FILE" 2>&1; then
  write_status "completed" "Successfully updated to $LABEL."
else
  write_status "failed" "Update failed. Review update log details below."
fi
`;

  try {
    fs.writeFileSync(tmpRunner, runnerScript, { mode: 0o700 });
  } catch (err) {
    try { fs.unlinkSync(tmpBootstrap); } catch { /* ignore */ }
    const failed: AppUpdateInstallStatus = {
      state: 'failed',
      startedAt,
      finishedAt: new Date().toISOString(),
      targetRef: ref,
      targetLabel,
      message: `Unable to write updater runner script: ${err instanceof Error ? err.message : 'write failed'}`,
      logTail: null,
      mode: 'live',
    };
    writeLiveStatus(failed);
    return failed;
  }

  // Prefer systemd-run --no-block so the updater runs in its own cgroup and survives `systemctl restart samba-console`
  const hasSystemdRun = fs.existsSync('/usr/bin/systemd-run') || fs.existsSync('/bin/systemd-run');
  const systemdRunBin = fs.existsSync('/usr/bin/systemd-run') ? '/usr/bin/systemd-run' : '/bin/systemd-run';

  const scriptArgs = [
    tmpRunner,
    repo,
    ref,
    commitSha || '',
    UPDATE_STATUS_FILE,
    UPDATE_LOG_FILE,
    tmpBootstrap,
    startedAt,
    targetLabel,
    tmpRunner,
    versionLabel,
  ];

  const child = hasSystemdRun
    ? spawn(
        systemdRunBin,
        [
          '--unit',
          `samba-console-update-${Date.now()}`,
          '--collect',
          '--no-block',
          '--setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
          '--',
          '/bin/bash',
          ...scriptArgs,
        ],
        { detached: true, stdio: 'ignore' }
      )
    : spawn('/bin/bash', scriptArgs, { detached: true, stdio: 'ignore', cwd: '/tmp' });

  child.unref();
  return running;
}
