import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import type { SmbConfManpageCatalog, SmbConfOptionDoc, SmbConfOptionScope } from '../src/types.ts';

export const SAMBA_MANPAGE_URL = 'https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html';

const CACHE_FILE = path.resolve(process.cwd(), 'data', 'smb-conf-manpage.json');
const BUNDLED_FILE = path.resolve(process.cwd(), 'server', 'data', 'smb-conf-manpage.json');
const MAX_HTML_BYTES = 5 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 20_000;

let memoryCatalog: SmbConfManpageCatalog | null = null;
let memoryJsonBuffer: Buffer | null = null;
let memoryGzipBuffer: Buffer | null = null;

function setMemoryCatalog(catalog: SmbConfManpageCatalog): void {
  memoryCatalog = catalog;
  memoryJsonBuffer = Buffer.from(JSON.stringify(catalog), 'utf8');
  memoryGzipBuffer = zlib.gzipSync(memoryJsonBuffer, { level: 6 });
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex: string) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : '';
    })
    .replace(/&#(\d+);/g, (_m, dec: string) => {
      const code = parseInt(dec, 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : '';
    });
}

function htmlToPlainText(fragment: string): string {
  const withBreaks = fragment
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/?(?:p|div|li|tr|h[1-6]|pre|dt|dd)[^>]*>/gi, '\n');
  const stripped = withBreaks.replace(/<[^>]+>/g, '');
  return decodeHtmlEntities(stripped)
    .replace(/\r/g, '')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n[ \t]+/g, '\n')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

export function normalizeSmbOptionKey(name: string): string {
  return name.trim().toLowerCase().replace(/\s+/g, ' ');
}

function parseDefaultLine(text: string): string | null {
  const m = text.match(/^Default:\s*(.+)$/i);
  if (!m) return null;
  const val = m[1].trim();
  if (/^no default\b/i.test(val)) return 'No default';
  const eqIdx = val.indexOf('=');
  if (eqIdx >= 0) {
    return val.slice(eqIdx + 1).trim();
  }
  return val;
}

function parseExampleLine(text: string): string | null {
  const m = text.match(/^Example:\s*(.+)$/i);
  if (!m) return null;
  return m[1].trim();
}

function inferValueType(
  defaultValue: string | null,
  description: string
): { valueType: SmbConfOptionDoc['valueType']; enumValues?: string[] } {
  const defLower = (defaultValue || '').replace(/^"|"$/g, '').trim().toLowerCase();
  if (defLower === 'yes' || defLower === 'no' || defLower === 'true' || defLower === 'false') {
    return { valueType: 'boolean', enumValues: ['yes', 'no'] };
  }
  if (/^\s*This boolean parameter\b/i.test(description) || /\bboolean parameter\b/i.test(description.slice(0, 120))) {
    return { valueType: 'boolean', enumValues: ['yes', 'no'] };
  }
  if (defLower && /^\d+$/.test(defLower)) {
    return { valueType: 'integer' };
  }
  if (/\binteger\b/i.test(description.slice(0, 80))) {
    return { valueType: 'integer' };
  }
  const possibleMatch = description.match(/Possible values are\s+([^.]+)\./i);
  if (possibleMatch) {
    const candidates = possibleMatch[1]
      .split(/,| or /i)
      .map((s) => s.replace(/["'`]/g, '').trim())
      .filter((s) => s.length > 0 && s.length <= 32 && !/\s{3,}/.test(s));
    if (candidates.length >= 2 && candidates.length <= 12) {
      return { valueType: 'enum', enumValues: Array.from(new Set(candidates)) };
    }
  }
  return { valueType: 'string' };
}

export function parseSambaManpageHtml(html: string, fetchedAt = new Date().toISOString()): SmbConfManpageCatalog {
  const markerIdx = html.search(/<h2>\s*EXPLANATION OF EACH PARAMETER\s*<\/h2>/i);
  if (markerIdx < 0) {
    throw new Error('Could not locate "EXPLANATION OF EACH PARAMETER" section in Samba manpage HTML.');
  }

  let body = html.slice(markerIdx);
  const endMatch = body.search(/<div class="refsect1">\s*<a[^>]*><\/a>\s*<h2>\s*WARNINGS\s*<\/h2>/i);
  if (endMatch > 0) {
    body = body.slice(0, endMatch);
  }

  const headingRegex = /<h3 class="title"><a name="[^"]+"><\/a>([\s\S]*?)<\/h3>/gi;
  const headings: Array<{ index: number; end: number; rawTitle: string }> = [];
  let match: RegExpExecArray | null;
  while ((match = headingRegex.exec(body)) !== null) {
    headings.push({
      index: match.index,
      end: match.index + match[0].length,
      rawTitle: match[1],
    });
  }

  const options: SmbConfOptionDoc[] = [];
  const seen = new Set<string>();

  for (let i = 0; i < headings.length; i++) {
    const h = headings[i];
    const nextStart = i + 1 < headings.length ? headings[i + 1].index : body.length;
    const block = body.slice(h.end, nextStart);

    const titleText = htmlToPlainText(h.rawTitle).replace(/\s+/g, ' ').trim();
    const titleMatch = titleText.match(/^(.+?)\s*\(([GS](?:\/[GS])?)\)\s*$/);
    if (!titleMatch) continue;

    const name = titleMatch[1].trim();
    const scopeRaw = titleMatch[2].trim();
    const scope: SmbConfOptionScope =
      scopeRaw === 'G' || scopeRaw === 'S' || scopeRaw === 'G/S' ? scopeRaw : 'G/S';
    const normalizedName = normalizeSmbOptionKey(name);
    if (!name || seen.has(normalizedName)) continue;
    seen.add(normalizedName);

    const anchorMatch = block.match(/<a name="([A-Z0-9_.-]+)"><\/a>/);
    const anchorId = anchorMatch ? anchorMatch[1] : name.toUpperCase().replace(/[^A-Z0-9]/g, '');

    const ddMatch = block.match(/<dd>([\s\S]*?)<\/dd>/i);
    const ddHtml = ddMatch ? ddMatch[1] : block;

    const rawParagraphs: string[] = [];
    const pRegex = /<(?:p|pre)[^>]*>([\s\S]*?)<\/(?:p|pre)>/gi;
    let pm: RegExpExecArray | null;
    while ((pm = pRegex.exec(ddHtml)) !== null) {
      const text = htmlToPlainText(pm[1]);
      if (text) rawParagraphs.push(text);
    }

    if (rawParagraphs.length === 0) {
      const fallbackText = htmlToPlainText(ddHtml);
      if (fallbackText) rawParagraphs.push(fallbackText);
    }

    let defaultValue: string | null = null;
    const examples: string[] = [];
    const contentParagraphs: string[] = [];
    let synonymOf: string | null = null;

    for (const para of rawParagraphs) {
      const def = parseDefaultLine(para);
      if (def !== null && defaultValue === null) {
        defaultValue = def;
        continue;
      }
      const ex = parseExampleLine(para);
      if (ex !== null) {
        examples.push(ex);
        continue;
      }
      const synMatch = para.match(/This parameter is a synonym for\s+([^.\n]+)\.?/i);
      if (synMatch && !synonymOf) {
        synonymOf = synMatch[1].trim().replace(/\.$/, '');
      }
      contentParagraphs.push(para);
    }

    const description = contentParagraphs.join('\n\n').slice(0, 4000);
    const deprecated =
      /\bnow deprecated\b/i.test(description) ||
      /\bthis parameter is deprecated\b/i.test(description) ||
      /\bwill be removed in\b/i.test(description);

    const { valueType, enumValues } = inferValueType(defaultValue, description);

    options.push({
      name,
      normalizedName,
      scope,
      anchorId,
      url: `${SAMBA_MANPAGE_URL}#${encodeURIComponent(anchorId)}`,
      defaultValue,
      examples,
      description,
      paragraphs: contentParagraphs,
      synonymOf,
      deprecated,
      valueType,
      ...(enumValues ? { enumValues } : {}),
    });
  }

  options.sort((a, b) => a.normalizedName.localeCompare(b.normalizedName));

  return {
    sourceUrl: SAMBA_MANPAGE_URL,
    fetchedAt,
    count: options.length,
    options,
  };
}

function readCatalogFile(filePath: string): SmbConfManpageCatalog | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as SmbConfManpageCatalog;
    if (!parsed || !Array.isArray(parsed.options) || parsed.options.length < 100) return null;
    return parsed;
  } catch {
    return null;
  }
}

export async function getManpageCatalog(): Promise<SmbConfManpageCatalog> {
  if (memoryCatalog) return memoryCatalog;

  const cached = readCatalogFile(CACHE_FILE);
  if (cached) {
    setMemoryCatalog(cached);
    return cached;
  }

  const bundled = readCatalogFile(BUNDLED_FILE);
  if (bundled) {
    setMemoryCatalog(bundled);
    return bundled;
  }

  return refreshManpageCatalog();
}

export async function getManpageCatalogPayload(): Promise<{ json: Buffer; gzip: Buffer }> {
  if (!memoryJsonBuffer || !memoryGzipBuffer) {
    await getManpageCatalog();
  }
  return { json: memoryJsonBuffer!, gzip: memoryGzipBuffer! };
}

export async function refreshManpageCatalog(): Promise<SmbConfManpageCatalog> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const response = await fetch(SAMBA_MANPAGE_URL, {
      signal: controller.signal,
      headers: { Accept: 'text/html' },
    });
    if (!response.ok) {
      throw new Error(`Failed to fetch Samba manpage (HTTP ${response.status}).`);
    }
    const contentLength = Number(response.headers.get('content-length') || 0);
    if (contentLength > MAX_HTML_BYTES) {
      throw new Error('Samba manpage response exceeded maximum allowed size.');
    }
    const html = await response.text();
    if (html.length > MAX_HTML_BYTES) {
      throw new Error('Samba manpage response exceeded maximum allowed size.');
    }
    const catalog = parseSambaManpageHtml(html);
    if (catalog.options.length < 250) {
      throw new Error(`Parsed only ${catalog.options.length} options from Samba manpage; aborting cache update.`);
    }

    fs.mkdirSync(path.dirname(CACHE_FILE), { recursive: true });
    const tmp = `${CACHE_FILE}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(catalog), 'utf8');
    fs.renameSync(tmp, CACHE_FILE);

    setMemoryCatalog(catalog);
    return catalog;
  } finally {
    clearTimeout(timeout);
  }
}
