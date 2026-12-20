import fs from 'node:fs';
import path from 'node:path';
import { XMLParser } from 'fast-xml-parser';
import type {
  AdmxCategory,
  AdmxElement,
  AdmxEnumItem,
  AdmxListItem,
  AdmxPolicyDefinition,
  AdmxRegistryValue,
  AdmxTemplateCatalog,
} from '../src/types.ts';
import { safeJoinUnderRoot } from './cli.ts';

const MAX_ADMX_FILES = 600;
const MAX_XML_FILE_BYTES = 8 * 1024 * 1024;
const LOCALE_NAME_RE = /^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$/i;
const DANGEROUS_XML_DECL_RE = /<!\s*(DOCTYPE|ENTITY)\b/i;

const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  processEntities: false,
  parseTagValue: false,
  parseAttributeValue: false,
  trimValues: false,
  removeNSPrefix: true,
});

function decodeBasicXmlEntities(input: string): string {
  if (!input || !input.includes('&')) return input;
  return input.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|quot|apos|amp);/g, (full, ent: string) => {
    if (ent === 'lt') return '<';
    if (ent === 'gt') return '>';
    if (ent === 'quot') return '"';
    if (ent === 'apos') return "'";
    if (ent === 'amp') return '&';
    if (ent.startsWith('#x')) {
      const code = parseInt(ent.slice(2), 16);
      if (Number.isFinite(code) && code >= 0 && code <= 0x10ffff) {
        return String.fromCodePoint(code);
      }
      return full;
    }
    if (ent.startsWith('#')) {
      const code = parseInt(ent.slice(1), 10);
      if (Number.isFinite(code) && code >= 0 && code <= 0x10ffff) {
        return String.fromCodePoint(code);
      }
      return full;
    }
    return full;
  });
}

function decodeXmlBuffer(buf: Buffer): string {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return buf.subarray(2).toString('utf16le');
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.allocUnsafe(buf.length - 2);
    for (let i = 2; i + 1 < buf.length; i += 2) {
      swapped[i - 2] = buf[i + 1];
      swapped[i - 1] = buf[i];
    }
    return swapped.toString('utf16le');
  }
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    return buf.subarray(3).toString('utf8');
  }
  return buf.toString('utf8');
}

function asArray<T>(val: T | T[] | undefined | null): T[] {
  if (val === undefined || val === null) return [];
  return Array.isArray(val) ? val : [val];
}

function asRec(val: unknown): Record<string, unknown> | null {
  return val && typeof val === 'object' && !Array.isArray(val) ? (val as Record<string, unknown>) : null;
}

function attr(node: Record<string, unknown> | null, name: string): string {
  if (!node) return '';
  const raw = node[`@_${name}`];
  return typeof raw === 'string' ? decodeBasicXmlEntities(raw).trim() : '';
}

function boolAttr(node: Record<string, unknown> | null, name: string): boolean {
  const v = attr(node, name).toLowerCase();
  return v === 'true' || v === '1';
}

function numAttr(node: Record<string, unknown> | null, name: string): number | undefined {
  const v = attr(node, name);
  if (!v) return undefined;
  const n = Number(v);
  return Number.isFinite(n) ? n : undefined;
}

function textContent(node: unknown): string {
  if (typeof node === 'string') return decodeBasicXmlEntities(node).trim();
  const rec = asRec(node);
  if (rec && typeof rec['#text'] === 'string') {
    return decodeBasicXmlEntities(rec['#text']).trim();
  }
  return '';
}

function safeParseXmlFile(filePath: string): Record<string, unknown> {
  const stat = fs.statSync(filePath);
  if (!stat.isFile()) {
    throw new Error('Not a regular file');
  }
  if (stat.size > MAX_XML_FILE_BYTES) {
    throw new Error(`File exceeds ${MAX_XML_FILE_BYTES / (1024 * 1024)} MB safety limit`);
  }
  const raw = decodeXmlBuffer(fs.readFileSync(filePath));
  if (DANGEROUS_XML_DECL_RE.test(raw)) {
    throw new Error('XML contains disallowed DOCTYPE or ENTITY declarations');
  }
  const parsed = xmlParser.parse(raw);
  const root = asRec(parsed);
  if (!root) throw new Error('Invalid XML root document');
  return root;
}

function parseRegistryValue(node: unknown): AdmxRegistryValue | undefined {
  const rec = asRec(node);
  if (!rec) return undefined;
  if ('decimal' in rec) {
    const dec = asRec(rec.decimal);
    const val = attr(dec, 'value') || '0';
    return { type: 'decimal', value: val };
  }
  if ('string' in rec) {
    const str = rec.string;
    const val = typeof str === 'string' ? decodeBasicXmlEntities(str) : textContent(str);
    return { type: 'string', value: val };
  }
  if ('delete' in rec) {
    return { type: 'delete' };
  }
  return { type: 'none' };
}

function parseValueList(node: unknown, fallbackKey: string): AdmxListItem[] {
  const rec = asRec(node);
  if (!rec) return [];
  const items: AdmxListItem[] = [];
  for (const rawItem of asArray(rec.item)) {
    const item = asRec(rawItem);
    if (!item) continue;
    const key = attr(item, 'key') || fallbackKey;
    const valueName = attr(item, 'valueName');
    const val = parseRegistryValue(item.value);
    if (!key || !valueName || !val) continue;
    items.push({ key, valueName, value: val });
  }
  return items;
}

interface ParsedPresentationControl {
  label?: string;
  defaultValue?: string;
  defaultChecked?: boolean;
  defaultItem?: number;
  spinStep?: number;
}

interface ParsedAdml {
  strings: Map<string, string>;
  presentations: Map<string, Map<string, ParsedPresentationControl>>;
}

function parseAdmlDoc(root: Record<string, unknown>): ParsedAdml {
  const strings = new Map<string, string>();
  const presentations = new Map<string, Map<string, ParsedPresentationControl>>();

  const pr = asRec(root.policyDefinitionResources);
  const resources = asRec(pr?.resources);
  if (!resources) return { strings, presentations };

  const stringTable = asRec(resources.stringTable);
  for (const s of asArray(stringTable?.string)) {
    const rec = asRec(s);
    const id = attr(rec, 'id');
    if (id) strings.set(id, textContent(rec));
  }

  const presTable = asRec(resources.presentationTable);
  for (const p of asArray(presTable?.presentation)) {
    const presRec = asRec(p);
    const presId = attr(presRec, 'id');
    if (!presRec || !presId) continue;
    const controls = new Map<string, ParsedPresentationControl>();

    const visit = (tag: string, rawCtrl: unknown) => {
      const ctrl = asRec(rawCtrl);
      if (!ctrl) return;
      const refId = attr(ctrl, 'refId');
      if (!refId) return;
      const existing = controls.get(refId) || {};
      if (tag === 'checkBox') {
        existing.label = textContent(ctrl) || existing.label;
        if (attr(ctrl, 'defaultChecked')) {
          existing.defaultChecked = boolAttr(ctrl, 'defaultChecked');
        }
      } else if (tag === 'textBox') {
        const lbl = textContent(ctrl.label);
        const def = textContent(ctrl.defaultValue);
        if (lbl) existing.label = lbl;
        if (def) existing.defaultValue = def;
      } else if (tag === 'decimalTextBox') {
        existing.label = textContent(ctrl) || existing.label;
        const def = attr(ctrl, 'defaultValue');
        const step = numAttr(ctrl, 'spinStep');
        if (def) existing.defaultValue = def;
        if (step !== undefined) existing.spinStep = step;
      } else if (tag === 'longDecimalTextBox') {
        existing.label = textContent(ctrl) || existing.label;
        const def = attr(ctrl, 'defaultValue');
        const step = numAttr(ctrl, 'spinStep');
        if (def) existing.defaultValue = def;
        if (step !== undefined) existing.spinStep = step;
      } else if (tag === 'dropdownList') {
        existing.label = textContent(ctrl) || existing.label;
        const defItem = numAttr(ctrl, 'defaultItem');
        if (defItem !== undefined) existing.defaultItem = defItem;
      } else if (tag === 'listBox') {
        existing.label = textContent(ctrl) || existing.label;
      } else if (tag === 'multiTextBox') {
        existing.label = textContent(ctrl) || existing.label;
      } else if (tag === 'comboBox') {
        const lbl = textContent(ctrl.label);
        const def = textContent(ctrl.default);
        if (lbl) existing.label = lbl;
        if (def) existing.defaultValue = def;
      }
      controls.set(refId, existing);
    };

    const tags = [
      'checkBox',
      'textBox',
      'decimalTextBox',
      'longDecimalTextBox',
      'dropdownList',
      'listBox',
      'multiTextBox',
      'comboBox',
    ];
    for (const tag of tags) {
      for (const node of asArray(presRec[tag])) {
        visit(tag, node);
      }
    }
    presentations.set(presId, controls);
  }

  return { strings, presentations };
}

function resolveRefId(rawRef: string): string | null {
  const m = rawRef.match(/^\$\((string|presentation)\.([^)]+)\)$/);
  return m ? m[2] : null;
}

function resolveString(raw: string, strings: Map<string, string>, fallbackStrings?: Map<string, string>): string {
  if (!raw) return '';
  const id = resolveRefId(raw);
  if (!id) return raw;
  return strings.get(id) ?? fallbackStrings?.get(id) ?? id;
}

function resolveScopedRef(
  ref: string,
  targetNs: string,
  usingMap: Map<string, string>
): string {
  if (!ref) return '';
  if (ref.includes(':')) {
    const [prefix, localName] = ref.split(':', 2);
    const ns = usingMap.get(prefix) || prefix;
    return `${ns}:${localName}`;
  }
  return `${targetNs}:${ref}`;
}

function detectAvailableLanguages(targetDir: string): string[] {
  const langs: string[] = [];
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(targetDir, { withFileTypes: true });
  } catch {
    return [];
  }
  for (const ent of entries) {
    if (!ent.isDirectory() || ent.isSymbolicLink()) continue;
    if (!LOCALE_NAME_RE.test(ent.name)) continue;
    const sub = safeJoinUnderRoot(targetDir, ent.name);
    if (!sub) continue;
    try {
      const files = fs.readdirSync(sub);
      if (files.some((f) => f.toLowerCase().endsWith('.adml'))) {
        langs.push(ent.name);
      }
    } catch {
      // skip unreadable locale folder
    }
  }
  return langs.sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
}

export function pickDefaultLanguage(available: string[], requested?: string): string {
  if (available.length === 0) return 'en-US';
  if (requested) {
    const exact = available.find((l) => l.toLowerCase() === requested.trim().toLowerCase());
    if (exact) return exact;
  }
  const enUs = available.find((l) => l.toLowerCase() === 'en-us');
  if (enUs) return enUs;
  const enAny = available.find((l) => l.toLowerCase().startsWith('en-'));
  return enAny || available[0];
}

interface CacheEntry {
  signature: string;
  catalog: AdmxTemplateCatalog;
}

const catalogCache = new Map<string, CacheEntry>();

function buildDirectorySignature(targetDir: string, admxFiles: string[], langDirs: string[]): string {
  const parts: string[] = [];
  for (const file of admxFiles) {
    const full = safeJoinUnderRoot(targetDir, file);
    if (!full) continue;
    try {
      const st = fs.statSync(full);
      parts.push(`a:${file}:${st.size}:${Math.floor(st.mtimeMs)}`);
    } catch {
      // ignore
    }
  }
  for (const lang of langDirs) {
    const dirPath = safeJoinUnderRoot(targetDir, lang);
    if (!dirPath) continue;
    try {
      const files = fs.readdirSync(dirPath).filter((f) => f.toLowerCase().endsWith('.adml')).sort();
      for (const f of files) {
        const full = safeJoinUnderRoot(dirPath, f);
        if (!full) continue;
        const st = fs.statSync(full);
        parts.push(`l:${lang}/${f}:${st.size}:${Math.floor(st.mtimeMs)}`);
      }
    } catch {
      // ignore
    }
  }
  return parts.join('|');
}

interface RawCategoryEntry {
  id: string;
  name: string;
  parentId: string | null;
  displayName: string;
  explainText: string;
  sourceFile: string;
}

export function loadLiveAdmxCatalog(targetDir: string, requestedLanguage?: string): AdmxTemplateCatalog {
  const warnings: string[] = [];
  if (!targetDir || !fs.existsSync(targetDir)) {
    return {
      source: 'sysvol',
      targetDir,
      availableLanguages: [],
      selectedLanguage: 'en-US',
      categories: [],
      policies: [],
      warnings: [],
      fileCount: 0,
      loadedAt: new Date().toISOString(),
    };
  }

  const availableLanguages = detectAvailableLanguages(targetDir);
  const selectedLanguage = pickDefaultLanguage(availableLanguages, requestedLanguage);
  const fallbackLanguage = availableLanguages.find((l) => l.toLowerCase() === 'en-us');

  let admxFiles: string[] = [];
  try {
    admxFiles = fs
      .readdirSync(targetDir, { withFileTypes: true })
      .filter((d) => d.isFile() && !d.isSymbolicLink() && d.name.toLowerCase().endsWith('.admx'))
      .map((d) => d.name)
      .sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
  } catch (err) {
    return {
      source: 'sysvol',
      targetDir,
      availableLanguages,
      selectedLanguage,
      categories: [],
      policies: [],
      warnings: [`Could not read PolicyDefinitions directory: ${err instanceof Error ? err.message : 'error'}`],
      fileCount: 0,
      loadedAt: new Date().toISOString(),
    };
  }

  if (admxFiles.length > MAX_ADMX_FILES) {
    warnings.push(`Showing first ${MAX_ADMX_FILES} of ${admxFiles.length} ADMX template files.`);
    admxFiles = admxFiles.slice(0, MAX_ADMX_FILES);
  }

  const langDirsForSig = Array.from(
    new Set([selectedLanguage, fallbackLanguage].filter((l): l is string => Boolean(l)))
  );
  const cacheKey = `${targetDir}::${selectedLanguage.toLowerCase()}`;
  const sig = buildDirectorySignature(targetDir, admxFiles, langDirsForSig);
  const cached = catalogCache.get(cacheKey);
  if (cached && cached.signature === sig) {
    return cached.catalog;
  }

  const loadAdmlForFile = (baseName: string, lang: string | undefined): ParsedAdml | null => {
    if (!lang) return null;
    const admlDir = safeJoinUnderRoot(targetDir, lang);
    if (!admlDir || !fs.existsSync(admlDir)) return null;
    try {
      const targetName = `${baseName}.adml`.toLowerCase();
      const actual = fs.readdirSync(admlDir).find((f) => f.toLowerCase() === targetName);
      if (!actual) return null;
      const fullPath = safeJoinUnderRoot(admlDir, actual);
      if (!fullPath) return null;
      return parseAdmlDoc(safeParseXmlFile(fullPath));
    } catch (err) {
      warnings.push(`Skipped ${lang}/${baseName}.adml: ${err instanceof Error ? err.message : 'parse error'}`);
      return null;
    }
  };

  const categoryMap = new Map<string, RawCategoryEntry>();
  const supportedOnMap = new Map<string, string>();
  const policies: AdmxPolicyDefinition[] = [];
  const pendingCategoryParents: Array<{ id: string; parentRef: string; targetNs: string; usingMap: Map<string, string> }> = [];
  const pendingPolicyRefs: Array<{
    policy: AdmxPolicyDefinition;
    catRef: string;
    suppRef: string;
    targetNs: string;
    usingMap: Map<string, string>;
  }> = [];

  for (const fileName of admxFiles) {
    const fullPath = safeJoinUnderRoot(targetDir, fileName);
    if (!fullPath) continue;
    const baseName = fileName.slice(0, -5);

    let root: Record<string, unknown>;
    try {
      root = safeParseXmlFile(fullPath);
    } catch (err) {
      warnings.push(`Skipped ${fileName}: ${err instanceof Error ? err.message : 'parse error'}`);
      continue;
    }

    const defs = asRec(root.policyDefinitions);
    if (!defs) continue;

    const adml = loadAdmlForFile(baseName, selectedLanguage);
    const fallbackAdml =
      fallbackLanguage && fallbackLanguage.toLowerCase() !== selectedLanguage.toLowerCase()
        ? loadAdmlForFile(baseName, fallbackLanguage)
        : null;
    const strings = adml?.strings || fallbackAdml?.strings || new Map<string, string>();
    const fbStrings = fallbackAdml?.strings;
    const presentations = adml?.presentations || fallbackAdml?.presentations || new Map();

    // Parse namespaces
    const nsBlock = asRec(defs.policyNamespaces);
    const targetNode = asRec(nsBlock?.target);
    const targetNs = attr(targetNode, 'namespace') || baseName;
    const targetPrefix = attr(targetNode, 'prefix');
    const usingMap = new Map<string, string>();
    if (targetPrefix) usingMap.set(targetPrefix, targetNs);
    for (const u of asArray(nsBlock?.using)) {
      const uRec = asRec(u);
      const p = attr(uRec, 'prefix');
      const ns = attr(uRec, 'namespace');
      if (p && ns) usingMap.set(p, ns);
    }

    // SupportedOn definitions
    const suppBlock = asRec(defs.supportedOn);
    const suppDefs = asRec(suppBlock?.definitions);
    for (const d of asArray(suppDefs?.definition)) {
      const dRec = asRec(d);
      const name = attr(dRec, 'name');
      if (!name) continue;
      const disp = resolveString(attr(dRec, 'displayName'), strings, fbStrings);
      supportedOnMap.set(`${targetNs}:${name}`, disp || name);
    }

    // Categories
    const catsBlock = asRec(defs.categories);
    for (const c of asArray(catsBlock?.category)) {
      const cRec = asRec(c);
      const name = attr(cRec, 'name');
      if (!name) continue;
      const id = `${targetNs}:${name}`;
      const displayName = resolveString(attr(cRec, 'displayName'), strings, fbStrings) || name;
      const explainText = resolveString(attr(cRec, 'explainText'), strings, fbStrings);
      const parentRec = asRec(cRec?.parentCategory);
      const parentRef = attr(parentRec, 'ref');

      categoryMap.set(id, {
        id,
        name,
        parentId: null,
        displayName,
        explainText,
        sourceFile: fileName,
      });
      if (parentRef) {
        pendingCategoryParents.push({ id, parentRef, targetNs, usingMap });
      }
    }

    // Policies
    const polsBlock = asRec(defs.policies);
    for (const p of asArray(polsBlock?.policy)) {
      const pRec = asRec(p);
      const name = attr(pRec, 'name');
      const key = attr(pRec, 'key');
      if (!name || !key) continue;

      const rawClass = attr(pRec, 'class');
      const policyClass: 'Machine' | 'User' | 'Both' =
        rawClass === 'Machine' || rawClass === 'User' || rawClass === 'Both' ? rawClass : 'Both';
      const valueName = attr(pRec, 'valueName') || undefined;
      const displayName = resolveString(attr(pRec, 'displayName'), strings, fbStrings) || name;
      const explainText = resolveString(attr(pRec, 'explainText'), strings, fbStrings);
      const presId = resolveRefId(attr(pRec, 'presentation'));
      const presControls: Map<string, ParsedPresentationControl> =
        (presId && presentations.get(presId)) || new Map();

      const enabledValue = parseRegistryValue(pRec?.enabledValue);
      const disabledValue = parseRegistryValue(pRec?.disabledValue);
      const enabledList = parseValueList(pRec?.enabledList, key);
      const disabledList = parseValueList(pRec?.disabledList, key);

      const elements: AdmxElement[] = [];
      const elBlock = asRec(pRec?.elements);
      if (elBlock) {
        for (const rawEl of asArray(elBlock.boolean)) {
          const el = asRec(rawEl);
          const id = attr(el, 'id');
          const elValName = attr(el, 'valueName');
          if (!id || !elValName) continue;
          const ctrl = presControls.get(id);
          const elKey = attr(el, 'key') || undefined;
          elements.push({
            kind: 'boolean',
            id,
            valueName: elValName,
            key: elKey,
            label: ctrl?.label || id,
            defaultChecked: ctrl?.defaultChecked,
            trueValue: parseRegistryValue(el?.trueValue),
            falseValue: parseRegistryValue(el?.falseValue),
            trueList: parseValueList(el?.trueList, elKey || key),
            falseList: parseValueList(el?.falseList, elKey || key),
          });
        }

        for (const rawEl of asArray(elBlock.decimal)) {
          const el = asRec(rawEl);
          const id = attr(el, 'id');
          const elValName = attr(el, 'valueName');
          if (!id || !elValName) continue;
          const ctrl = presControls.get(id);
          const defVal = ctrl?.defaultValue !== undefined ? Number(ctrl.defaultValue) : undefined;
          elements.push({
            kind: 'decimal',
            id,
            valueName: elValName,
            key: attr(el, 'key') || undefined,
            label: ctrl?.label || id,
            required: boolAttr(el, 'required'),
            minValue: numAttr(el, 'minValue'),
            maxValue: numAttr(el, 'maxValue'),
            defaultValue: defVal !== undefined && Number.isFinite(defVal) ? defVal : undefined,
            spinStep: ctrl?.spinStep,
            soft: boolAttr(el, 'soft'),
            storeAsText: boolAttr(el, 'storeAsText'),
          });
        }

        for (const rawEl of asArray(elBlock.longDecimal)) {
          const el = asRec(rawEl);
          const id = attr(el, 'id');
          const elValName = attr(el, 'valueName');
          if (!id || !elValName) continue;
          const ctrl = presControls.get(id);
          const defVal = ctrl?.defaultValue !== undefined ? Number(ctrl.defaultValue) : undefined;
          elements.push({
            kind: 'longDecimal',
            id,
            valueName: elValName,
            key: attr(el, 'key') || undefined,
            label: ctrl?.label || id,
            required: boolAttr(el, 'required'),
            minValue: numAttr(el, 'minValue'),
            maxValue: numAttr(el, 'maxValue'),
            defaultValue: defVal !== undefined && Number.isFinite(defVal) ? defVal : undefined,
            spinStep: ctrl?.spinStep,
            soft: boolAttr(el, 'soft'),
            storeAsText: boolAttr(el, 'storeAsText'),
          });
        }

        for (const rawEl of asArray(elBlock.text)) {
          const el = asRec(rawEl);
          const id = attr(el, 'id');
          const elValName = attr(el, 'valueName');
          if (!id || !elValName) continue;
          const ctrl = presControls.get(id);
          elements.push({
            kind: 'text',
            id,
            valueName: elValName,
            key: attr(el, 'key') || undefined,
            label: ctrl?.label || id,
            required: boolAttr(el, 'required'),
            maxLength: numAttr(el, 'maxLength'),
            defaultValue: ctrl?.defaultValue,
            expandable: boolAttr(el, 'expandable'),
            soft: boolAttr(el, 'soft'),
          });
        }

        for (const rawEl of asArray(elBlock.multiText)) {
          const el = asRec(rawEl);
          const id = attr(el, 'id');
          const elValName = attr(el, 'valueName');
          if (!id || !elValName) continue;
          const ctrl = presControls.get(id);
          elements.push({
            kind: 'multiText',
            id,
            valueName: elValName,
            key: attr(el, 'key') || undefined,
            label: ctrl?.label || id,
            required: boolAttr(el, 'required'),
            maxLength: numAttr(el, 'maxLength'),
            soft: boolAttr(el, 'soft'),
          });
        }

        for (const rawEl of asArray(elBlock.enum)) {
          const el = asRec(rawEl);
          const id = attr(el, 'id');
          const elValName = attr(el, 'valueName');
          if (!id || !elValName) continue;
          const ctrl = presControls.get(id);
          const elKey = attr(el, 'key') || key;
          const items: AdmxEnumItem[] = [];
          for (const rawItem of asArray(el?.item)) {
            const itemRec = asRec(rawItem);
            if (!itemRec) continue;
            const itemVal = parseRegistryValue(itemRec.value);
            if (!itemVal) continue;
            items.push({
              displayName: resolveString(attr(itemRec, 'displayName'), strings, fbStrings) || 'Option',
              value: itemVal,
              valueList: parseValueList(itemRec.valueList, elKey),
            });
          }
          if (items.length === 0) continue;
          elements.push({
            kind: 'enum',
            id,
            valueName: elValName,
            key: attr(el, 'key') || undefined,
            label: ctrl?.label || id,
            required: boolAttr(el, 'required'),
            defaultIndex: ctrl?.defaultItem,
            items,
          });
        }

        for (const rawEl of asArray(elBlock.list)) {
          const el = asRec(rawEl);
          const id = attr(el, 'id');
          const elKey = attr(el, 'key');
          if (!id || !elKey) continue;
          const ctrl = presControls.get(id);
          elements.push({
            kind: 'list',
            id,
            key: elKey,
            label: ctrl?.label || id,
            required: boolAttr(el, 'required'),
            valuePrefix: attr(el, 'valuePrefix') || undefined,
            explicitValue: boolAttr(el, 'explicitValue'),
            additive: boolAttr(el, 'additive'),
            expandable: boolAttr(el, 'expandable'),
          });
        }
      }

      const catNode = asRec(pRec?.parentCategory);
      const catRef = attr(catNode, 'ref');
      const suppNode = asRec(pRec?.supportedOn);
      const suppRef = attr(suppNode, 'ref');

      const policy: AdmxPolicyDefinition = {
        id: `${targetNs}:${name}`,
        name,
        namespace: targetNs,
        policyClass,
        categoryId: '',
        displayName,
        explainText,
        supportedOn: '',
        sourceFile: fileName,
        key,
        valueName,
        enabledValue,
        disabledValue,
        ...(enabledList.length ? { enabledList } : {}),
        ...(disabledList.length ? { disabledList } : {}),
        elements,
      };
      policies.push(policy);
      pendingPolicyRefs.push({ policy, catRef, suppRef, targetNs, usingMap });
    }
  }

  // Resolve parent category IDs
  for (const item of pendingCategoryParents) {
    const cat = categoryMap.get(item.id);
    if (!cat) continue;
    const parentId = resolveScopedRef(item.parentRef, item.targetNs, item.usingMap);
    if (parentId && parentId !== item.id && categoryMap.has(parentId)) {
      cat.parentId = parentId;
    }
  }

  // Resolve policy categories & supportedOn labels
  for (const item of pendingPolicyRefs) {
    const resolvedCat = item.catRef ? resolveScopedRef(item.catRef, item.targetNs, item.usingMap) : '';
    if (resolvedCat && categoryMap.has(resolvedCat)) {
      item.policy.categoryId = resolvedCat;
    } else if (resolvedCat) {
      // Create placeholder bucket so no policy is lost if a referenced base ADMX is absent
      const localName = resolvedCat.split(':').pop() || resolvedCat;
      categoryMap.set(resolvedCat, {
        id: resolvedCat,
        name: localName,
        parentId: null,
        displayName: localName,
        explainText: '',
        sourceFile: item.policy.sourceFile,
      });
      item.policy.categoryId = resolvedCat;
    } else {
      const uncatId = 'uncategorized:General';
      if (!categoryMap.has(uncatId)) {
        categoryMap.set(uncatId, {
          id: uncatId,
          name: 'General',
          parentId: null,
          displayName: 'General',
          explainText: '',
          sourceFile: item.policy.sourceFile,
        });
      }
      item.policy.categoryId = uncatId;
    }

    if (item.suppRef) {
      const resolvedSupp = resolveScopedRef(item.suppRef, item.targetNs, item.usingMap);
      item.policy.supportedOn =
        supportedOnMap.get(resolvedSupp) || item.suppRef.split(':').pop() || item.suppRef;
    }
  }

  const catalog: AdmxTemplateCatalog = {
    source: 'sysvol',
    targetDir,
    availableLanguages,
    selectedLanguage,
    categories: Array.from(categoryMap.values()).sort((a, b) =>
      a.displayName.localeCompare(b.displayName, undefined, { sensitivity: 'base' })
    ),
    policies: policies.sort((a, b) =>
      a.displayName.localeCompare(b.displayName, undefined, { sensitivity: 'base' })
    ),
    warnings,
    fileCount: admxFiles.length,
    loadedAt: new Date().toISOString(),
  };

  catalogCache.set(cacheKey, { signature: sig, catalog });
  return catalog;
}

export function clearAdmxCatalogCache(): void {
  catalogCache.clear();
}

// ---------------------------------------------------------------------------
// Realistic Simulator ADMX/ADML Catalog (en-US & fr-FR sample locales)
// ---------------------------------------------------------------------------

interface LocalizedText {
  'en-US': string;
  'fr-FR': string;
}

function pickLocale(text: LocalizedText, lang: string): string {
  return lang.toLowerCase() === 'fr-fr' ? text['fr-FR'] : text['en-US'];
}

export function buildSimulatorAdmxCatalog(
  targetDir: string,
  requestedLanguage?: string,
  hasExtraLang = true
): AdmxTemplateCatalog {
  const availableLanguages = hasExtraLang ? ['en-US', 'fr-FR'] : ['en-US'];
  const selectedLanguage = pickDefaultLanguage(availableLanguages, requestedLanguage);
  const L = (en: string, fr: string) => pickLocale({ 'en-US': en, 'fr-FR': fr }, selectedLanguage);

  const categories: AdmxCategory[] = [
    {
      id: 'Windows:WindowsComponents',
      name: 'WindowsComponents',
      parentId: null,
      displayName: L('Windows Components', 'Composants Windows'),
      explainText: L(
        'Contains policies for built-in Windows applications, browsers, security services, and update components.',
        'Contient les stratégies des applications Windows intégrées, navigateurs et services de sécurité.'
      ),
      sourceFile: 'Windows.admx',
    },
    {
      id: 'Windows:AutoPlay',
      name: 'AutoPlay',
      parentId: 'Windows:WindowsComponents',
      displayName: L('AutoPlay Policies', 'Stratégies de lecture automatique'),
      explainText: L(
        'Controls automatic execution of removable media and drives.',
        'Contrôle l’exécution automatique des supports et lecteurs amovibles.'
      ),
      sourceFile: 'WindowsExplorer.admx',
    },
    {
      id: 'Windows:WindowsDefender',
      name: 'WindowsDefender',
      parentId: 'Windows:WindowsComponents',
      displayName: L('Microsoft Defender Antivirus', 'Antivirus Microsoft Defender'),
      explainText: L(
        'Configures real-time scanning, cloud protection, and signature update behavior.',
        'Configure l’analyse en temps réel et la protection antivirus.'
      ),
      sourceFile: 'WindowsDefender.admx',
    },
    {
      id: 'Windows:WindowsUpdate',
      name: 'WindowsUpdate',
      parentId: 'Windows:WindowsComponents',
      displayName: L('Windows Update', 'Windows Update'),
      explainText: L(
        'Manages intranet update servers and restart scheduling for managed devices.',
        'Gère les serveurs de mise à jour intranet et les redémarrages.'
      ),
      sourceFile: 'WindowsUpdate.admx',
    },
    {
      id: 'Windows:PowerShell',
      name: 'PowerShell',
      parentId: 'Windows:WindowsComponents',
      displayName: L('Windows PowerShell', 'Windows PowerShell'),
      explainText: L(
        'Governs script execution policy and script block logging.',
        'Régule la stratégie d’exécution et la journalisation des scripts PowerShell.'
      ),
      sourceFile: 'PowerShellExecutionPolicy.admx',
    },
    {
      id: 'Windows:Edge',
      name: 'Edge',
      parentId: 'Windows:WindowsComponents',
      displayName: L('Microsoft Edge', 'Microsoft Edge'),
      explainText: L(
        'Configures browser startup behavior, managed homepage, and startup URL lists.',
        'Configure le démarrage du navigateur, la page d’accueil et les URL gérées.'
      ),
      sourceFile: 'MSEdge.admx',
    },
    {
      id: 'Windows:DNSClient',
      name: 'DNSClient',
      parentId: 'Windows:WindowsComponents',
      displayName: L('DNS Client', 'Client DNS'),
      explainText: L(
        'Controls name resolution behavior including multicast LLMNR traffic.',
        'Contrôle la résolution de noms, y compris le trafic multicast LLMNR.'
      ),
      sourceFile: 'DnsClient.admx',
    },
    {
      id: 'Windows:System',
      name: 'System',
      parentId: null,
      displayName: L('System', 'Système'),
      explainText: L(
        'Core operating system logon, SMB hardening, command prompt, and removable storage settings.',
        'Paramètres de connexion, de durcissement SMB, d’invite de commandes et de stockage amovible.'
      ),
      sourceFile: 'System.admx',
    },
    {
      id: 'Windows:SystemLogon',
      name: 'SystemLogon',
      parentId: 'Windows:System',
      displayName: L('Logon & Interactive Sign-In', 'Ouverture de session'),
      explainText: L(
        'Settings controlling legal notices, inactivity timeouts, and fast user switching.',
        'Paramètres contrôlant les avis juridiques, l’inactivité et le changement rapide d’utilisateur.'
      ),
      sourceFile: 'System.admx',
    },
    {
      id: 'Windows:NetworkSMB',
      name: 'NetworkSMB',
      parentId: 'Windows:System',
      displayName: L('Network & SMB Hardening', 'Réseau et durcissement SMB'),
      explainText: L(
        'Legacy protocol disabling, packet signing, and NTLM authentication restrictions.',
        'Désactivation des protocoles hérités, signature SMB et restrictions NTLM.'
      ),
      sourceFile: 'CustomCorp.admx',
    },
    {
      id: 'Windows:RemovableStorage',
      name: 'RemovableStorage',
      parentId: 'Windows:System',
      displayName: L('Removable Storage Access', 'Accès au stockage amovible'),
      explainText: L(
        'Controls USB mass storage driver availability on domain workstations.',
        'Contrôle la disponibilité du pilote de stockage USB sur les postes du domaine.'
      ),
      sourceFile: 'RemovableStorage.admx',
    },
    {
      id: 'Windows:ControlPanel',
      name: 'ControlPanel',
      parentId: null,
      displayName: L('Control Panel', 'Panneau de configuration'),
      explainText: L(
        'User restrictions for Control Panel, System Tools, and Desktop display settings.',
        'Restrictions utilisateur pour le Panneau de configuration et le Bureau.'
      ),
      sourceFile: 'ControlPanel.admx',
    },
    {
      id: 'Windows:Personalization',
      name: 'Personalization',
      parentId: 'Windows:ControlPanel',
      displayName: L('Personalization & Screen Saver', 'Personnalisation et écran de veille'),
      explainText: L(
        'Configures corporate desktop wallpaper and idle screen saver lock rules.',
        'Configure le fond d’écran d’entreprise et le verrouillage de l’écran de veille.'
      ),
      sourceFile: 'ControlPanel.admx',
    },
    {
      id: 'Corp:CustomBaseline',
      name: 'CustomBaseline',
      parentId: null,
      displayName: L('Corporate Baseline', 'Référentiel d’entreprise'),
      explainText: L(
        'Custom internal policies imported from CustomCorp.admx.',
        'Stratégies internes personnalisées importées depuis CustomCorp.admx.'
      ),
      sourceFile: 'CustomCorp.admx',
    },
  ];

  const policies: AdmxPolicyDefinition[] = [
    // Network & SMB (Machine)
    {
      id: 'Corp:DisableSMB1',
      name: 'DisableSMB1',
      namespace: 'Corp',
      policyClass: 'Machine',
      categoryId: 'Windows:NetworkSMB',
      displayName: L('Disable SMBv1 Server Protocol', 'Désactiver le protocole serveur SMBv1'),
      explainText: L(
        'This policy setting controls whether the legacy SMBv1 file-sharing server protocol is enabled.\n\nIf you enable this policy setting, SMBv1 is disabled (sets SMB1 = 0) to mitigate legacy relay and exploit risks.\nIf you disable this policy setting, SMBv1 is explicitly allowed (sets SMB1 = 1).',
        'Ce paramètre contrôle l’activation du protocole SMBv1 hérité.\n\nSi vous l’activez, SMBv1 est désactivé (SMB1 = 0) pour réduire les risques de sécurité.\nSi vous le désactivez, SMBv1 est explicitement autorisé (SMB1 = 1).'
      ),
      supportedOn: L('At least Windows Server 2016 / Windows 10', 'Windows Server 2016 / Windows 10 minimum'),
      sourceFile: 'CustomCorp.admx',
      key: 'SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters',
      valueName: 'SMB1',
      enabledValue: { type: 'decimal', value: '0' },
      disabledValue: { type: 'decimal', value: '1' },
      elements: [],
    },
    {
      id: 'Corp:RequireSMBSigning',
      name: 'RequireSMBSigning',
      namespace: 'Corp',
      policyClass: 'Machine',
      categoryId: 'Windows:NetworkSMB',
      displayName: L('Require SMB Server Packet Signing', 'Exiger la signature des paquets serveur SMB'),
      explainText: L(
        'Determines whether the SMB server requires digital packet signing on incoming connections.\n\nIf you enable this policy setting, unsigned SMB requests are rejected.\nIf you disable this policy setting, signing is optional.',
        'Détermine si le serveur SMB exige la signature numérique des paquets sur les connexions entrantes.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'CustomCorp.admx',
      key: 'SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters',
      valueName: 'RequireSecuritySignature',
      enabledValue: { type: 'decimal', value: '1' },
      disabledValue: { type: 'decimal', value: '0' },
      elements: [],
    },
    {
      id: 'Corp:NtlmAuthLevel',
      name: 'NtlmAuthLevel',
      namespace: 'Corp',
      policyClass: 'Machine',
      categoryId: 'Windows:NetworkSMB',
      displayName: L('LAN Manager Authentication Level', 'Niveau d’authentification LAN Manager'),
      explainText: L(
        'Sets the authentication protocol used for network logins and prevents legacy LM/NTLMv1 downgrade attacks.\n\nSelect level 5 to send NTLMv2 responses only and refuse LM & NTLM.',
        'Définit le protocole d’authentification utilisé pour les connexions réseau et empêche la rétrogradation vers LM/NTLMv1.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'CustomCorp.admx',
      key: 'SYSTEM\\CurrentControlSet\\Control\\Lsa',
      elements: [
        {
          kind: 'enum',
          id: 'LmLevelEnum',
          valueName: 'LmCompatibilityLevel',
          label: L('Authentication level:', 'Niveau d’authentification :'),
          defaultIndex: 2,
          items: [
            { displayName: L('Send NTLMv2 response only', 'Envoyer NTLMv2 uniquement'), value: { type: 'decimal', value: '3' } },
            { displayName: L('Send NTLMv2 only, refuse LM', 'Envoyer NTLMv2, refuser LM'), value: { type: 'decimal', value: '4' } },
            { displayName: L('Send NTLMv2 only, refuse LM & NTLM', 'Envoyer NTLMv2, refuser LM et NTLM'), value: { type: 'decimal', value: '5' } },
          ],
        },
      ],
    },
    // DNS Client (Machine)
    {
      id: 'Windows:DisableLLMNR',
      name: 'DisableLLMNR',
      namespace: 'Windows',
      policyClass: 'Machine',
      categoryId: 'Windows:DNSClient',
      displayName: L('Turn off multicast name resolution (LLMNR)', 'Désactiver la résolution de noms multicast (LLMNR)'),
      explainText: L(
        'Disables Link-Local Multicast Name Resolution on client computers to prevent credential spoofing on local networks.\n\nIf you enable this policy setting, LLMNR is turned off.',
        'Désactive LLMNR sur les ordinateurs clients afin d’empêcher l’usurpation d’identifiants sur le réseau local.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'DnsClient.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient',
      valueName: 'EnableMulticast',
      enabledValue: { type: 'decimal', value: '0' },
      disabledValue: { type: 'decimal', value: '1' },
      elements: [],
    },
    // AutoPlay (Both)
    {
      id: 'Windows:NoDriveTypeAutoRun',
      name: 'NoDriveTypeAutoRun',
      namespace: 'Windows',
      policyClass: 'Both',
      categoryId: 'Windows:AutoPlay',
      displayName: L('Turn off Autoplay', 'Désactiver la lecture automatique'),
      explainText: L(
        'This policy setting allows you to turn off Autoplay on selected drive types.\n\nWhen you enable this policy setting, choose whether to disable Autoplay on CD-ROM and removable media drives or on all drives.',
        'Ce paramètre permet de désactiver la lecture automatique sur les types de lecteurs sélectionnés.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'WindowsExplorer.admx',
      key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer',
      elements: [
        {
          kind: 'enum',
          id: 'AutoPlayTurnOffChoice',
          valueName: 'NoDriveTypeAutoRun',
          label: L('Turn off Autoplay on:', 'Désactiver la lecture automatique sur :'),
          defaultIndex: 1,
          items: [
            { displayName: L('CD-ROM and removable media drives', 'Lecteurs CD-ROM et amovibles'), value: { type: 'decimal', value: '181' } },
            { displayName: L('All drives', 'Tous les lecteurs'), value: { type: 'decimal', value: '255' } },
          ],
        },
      ],
    },
    // Defender (Machine)
    {
      id: 'Windows:DisableRealTimeMonitoring',
      name: 'DisableRealTimeMonitoring',
      namespace: 'Windows',
      policyClass: 'Machine',
      categoryId: 'Windows:WindowsDefender',
      displayName: L('Turn off real-time protection', 'Désactiver la protection en temps réel'),
      explainText: L(
        'Controls Microsoft Defender Antivirus real-time scanning behavior.\n\nWarning: Enabling this setting disables live malware protection. It is strongly recommended to leave this Disabled or Not Configured on production systems.',
        'Contrôle l’analyse en temps réel de Microsoft Defender Antivirus.\n\nAvertissement : activer ce paramètre désactive la protection contre les logiciels malveillants.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'WindowsDefender.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection',
      valueName: 'DisableRealtimeMonitoring',
      enabledValue: { type: 'decimal', value: '1' },
      disabledValue: { type: 'decimal', value: '0' },
      elements: [],
    },
    {
      id: 'Windows:DefenderCloudBlockLevel',
      name: 'DefenderCloudBlockLevel',
      namespace: 'Windows',
      policyClass: 'Machine',
      categoryId: 'Windows:WindowsDefender',
      displayName: L('Select cloud protection level', 'Sélectionner le niveau de protection cloud'),
      explainText: L(
        'Determines how aggressive Microsoft Defender Antivirus is in blocking and scanning suspicious files via cloud intelligence.',
        'Détermine le niveau d’agressivité de Microsoft Defender Antivirus pour bloquer les fichiers suspects.'
      ),
      supportedOn: L('At least Windows 10 version 1709', 'Windows 10 version 1709 minimum'),
      sourceFile: 'WindowsDefender.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Windows Defender\\MpEngine',
      elements: [
        {
          kind: 'enum',
          id: 'CloudLevelEnum',
          valueName: 'MpCloudBlockLevel',
          label: L('Cloud blocking level:', 'Niveau de blocage cloud :'),
          defaultIndex: 1,
          items: [
            { displayName: L('Default', 'Par défaut'), value: { type: 'decimal', value: '0' } },
            { displayName: L('High', 'Élevé'), value: { type: 'decimal', value: '2' } },
            { displayName: L('High+', 'Élevé+'), value: { type: 'decimal', value: '4' } },
            { displayName: L('Zero tolerance', 'Tolérance zéro'), value: { type: 'decimal', value: '6' } },
          ],
        },
        {
          kind: 'decimal',
          id: 'CloudTimeout',
          valueName: 'MpBafsExtendedTimeout',
          label: L('Extended cloud check timeout (seconds):', 'Délai supplémentaire d’analyse cloud (secondes) :'),
          minValue: 0,
          maxValue: 50,
          defaultValue: 20,
          spinStep: 5,
        },
      ],
    },
    // Windows Update (Machine)
    {
      id: 'Windows:NoAutoReboot',
      name: 'NoAutoReboot',
      namespace: 'Windows',
      policyClass: 'Machine',
      categoryId: 'Windows:WindowsUpdate',
      displayName: L('No auto-restart with logged on users for scheduled updates', 'Pas de redémarrage automatique avec utilisateurs connectés'),
      explainText: L(
        'Prevents Windows Update from automatically restarting a computer after scheduled installation when a user is signed in.',
        'Empêche Windows Update de redémarrer automatiquement un ordinateur lorsqu’un utilisateur est connecté.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'WindowsUpdate.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU',
      valueName: 'NoAutoRebootWithLoggedOnUsers',
      enabledValue: { type: 'decimal', value: '1' },
      disabledValue: { type: 'decimal', value: '0' },
      elements: [],
    },
    {
      id: 'Windows:CorpWsusServer',
      name: 'CorpWsusServer',
      namespace: 'Windows',
      policyClass: 'Machine',
      categoryId: 'Windows:WindowsUpdate',
      displayName: L('Specify intranet Microsoft update service location', 'Spécifier l’emplacement intranet du service Windows Update'),
      explainText: L(
        'Specifies an internal WSUS server URL for updates and status reporting instead of connecting directly to public update servers.',
        'Spécifie l’URL d’un serveur WSUS interne pour les mises à jour.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'WindowsUpdate.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate',
      elements: [
        {
          kind: 'text',
          id: 'WUServerUrl',
          valueName: 'WUServer',
          label: L('Set the intranet update service for detecting updates:', 'Serveur de mise à jour intranet :'),
          required: true,
          defaultValue: 'https://wsus.internal:8531',
        },
        {
          kind: 'text',
          id: 'WUStatusUrl',
          valueName: 'WUStatusServer',
          label: L('Set the intranet statistics server:', 'Serveur de statistiques intranet :'),
          defaultValue: 'https://wsus.internal:8531',
        },
      ],
    },
    // PowerShell (Machine)
    {
      id: 'Windows:PowerShellExecutionPolicy',
      name: 'PowerShellExecutionPolicy',
      namespace: 'Windows',
      policyClass: 'Machine',
      categoryId: 'Windows:PowerShell',
      displayName: L('Turn on Script Execution', 'Activer l’exécution des scripts'),
      explainText: L(
        'Configures which PowerShell scripts are permitted to run on domain machines.',
        'Configure les scripts PowerShell autorisés à s’exécuter sur les machines du domaine.'
      ),
      supportedOn: L('At least Windows 10 / PowerShell 5.1', 'Windows 10 / PowerShell 5.1 minimum'),
      sourceFile: 'PowerShellExecutionPolicy.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell',
      valueName: 'EnableScripts',
      enabledValue: { type: 'decimal', value: '1' },
      disabledValue: { type: 'decimal', value: '0' },
      elements: [
        {
          kind: 'enum',
          id: 'ExecPolicyEnum',
          valueName: 'ExecutionPolicy',
          label: L('Execution Policy:', 'Stratégie d’exécution :'),
          defaultIndex: 1,
          items: [
            { displayName: L('Allow only signed scripts (AllSigned)', 'Scripts signés uniquement (AllSigned)'), value: { type: 'string', value: 'AllSigned' } },
            { displayName: L('Allow local scripts and remote signed scripts (RemoteSigned)', 'Scripts locaux et distants signés (RemoteSigned)'), value: { type: 'string', value: 'RemoteSigned' } },
            { displayName: L('Allow all scripts (Unrestricted)', 'Autoriser tous les scripts (Unrestricted)'), value: { type: 'string', value: 'Unrestricted' } },
          ],
        },
      ],
    },
    {
      id: 'Windows:ScriptBlockLogging',
      name: 'ScriptBlockLogging',
      namespace: 'Windows',
      policyClass: 'Machine',
      categoryId: 'Windows:PowerShell',
      displayName: L('Turn on PowerShell Script Block Logging', 'Activer la journalisation des blocs de script PowerShell'),
      explainText: L(
        'Records detailed processing of PowerShell commands, script blocks, and functions into the operational event log.',
        'Enregistre le traitement détaillé des commandes et scripts PowerShell dans le journal d’événements.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'PowerShellExecutionPolicy.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging',
      valueName: 'EnableScriptBlockLogging',
      enabledValue: { type: 'decimal', value: '1' },
      disabledValue: { type: 'decimal', value: '0' },
      elements: [
        {
          kind: 'boolean',
          id: 'InvocationLogging',
          valueName: 'EnableScriptBlockInvocationLogging',
          label: L('Log script block invocation start / stop events', 'Journaliser le début et la fin d’appel des blocs de script'),
          trueValue: { type: 'decimal', value: '1' },
          falseValue: { type: 'decimal', value: '0' },
        },
      ],
    },
    // Removable Storage (Machine)
    {
      id: 'Windows:DisableUSBSTOR',
      name: 'DisableUSBSTOR',
      namespace: 'Windows',
      policyClass: 'Machine',
      categoryId: 'Windows:RemovableStorage',
      displayName: L('Disable USB Mass Storage Driver', 'Désactiver le pilote de stockage de masse USB'),
      explainText: L(
        'Prevents USB flash drives and external hard disks from mounting by disabling the USBSTOR kernel service (Start = 4).',
        'Empêche le montage des clés USB et disques externes en désactivant le service USBSTOR (Start = 4).'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'RemovableStorage.admx',
      key: 'SYSTEM\\CurrentControlSet\\Services\\USBSTOR',
      valueName: 'Start',
      enabledValue: { type: 'decimal', value: '4' },
      disabledValue: { type: 'decimal', value: '3' },
      elements: [],
    },
    // System Logon (Machine)
    {
      id: 'Windows:InactivityTimeout',
      name: 'InactivityTimeout',
      namespace: 'Windows',
      policyClass: 'Machine',
      categoryId: 'Windows:SystemLogon',
      displayName: L('Interactive logon: Machine inactivity limit', 'Ouverture de session interactive : limite d’inactivité'),
      explainText: L(
        'Automatically locks the workstation console when no keyboard or mouse input is detected for the configured number of seconds.',
        'Verrouille automatiquement le poste lorsqu’aucune activité n’est détectée pendant la durée configurée.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'System.admx',
      key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
      elements: [
        {
          kind: 'decimal',
          id: 'InactivitySecs',
          valueName: 'InactivityTimeoutSecs',
          label: L('Seconds of inactivity before lock:', 'Secondes d’inactivité avant verrouillage :'),
          minValue: 0,
          maxValue: 599940,
          defaultValue: 900,
          spinStep: 60,
        },
      ],
    },
    {
      id: 'Windows:HideFastUserSwitching',
      name: 'HideFastUserSwitching',
      namespace: 'Windows',
      policyClass: 'Machine',
      categoryId: 'Windows:SystemLogon',
      displayName: L('Hide entry points for Fast User Switching', 'Masquer les points d’entrée du changement rapide d’utilisateur'),
      explainText: L(
        'Removes the Switch User option from the Start menu and lock screen so users must fully sign out before handing over a shared workstation.',
        'Supprime l’option Changer d’utilisateur du menu Démarrer et de l’écran de verrouillage.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'System.admx',
      key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
      valueName: 'HideFastUserSwitching',
      enabledValue: { type: 'decimal', value: '1' },
      disabledValue: { type: 'decimal', value: '0' },
      elements: [],
    },
    {
      id: 'Windows:LegalNotice',
      name: 'LegalNotice',
      namespace: 'Windows',
      policyClass: 'Machine',
      categoryId: 'Windows:SystemLogon',
      displayName: L('Interactive logon: Legal notice banner', 'Ouverture de session : bannière d’avis juridique'),
      explainText: L(
        'Displays a custom title and message dialog that users must acknowledge before signing in to Windows.',
        'Affiche un titre et un message d’avertissement avant la connexion.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'System.admx',
      key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
      elements: [
        {
          kind: 'text',
          id: 'LegalNoticeTitle',
          valueName: 'legalnoticecaption',
          label: L('Message title:', 'Titre du message :'),
          defaultValue: 'Authorized Access Only',
        },
        {
          kind: 'text',
          id: 'LegalNoticeBody',
          valueName: 'legalnoticetext',
          label: L('Message text:', 'Texte du message :'),
          defaultValue: 'This system is restricted to authorized domain users.',
        },
      ],
    },
    // Corporate Custom (Machine)
    {
      id: 'Corp:TrustedSitesList',
      name: 'TrustedSitesList',
      namespace: 'Corp',
      policyClass: 'Machine',
      categoryId: 'Corp:CustomBaseline',
      displayName: L('Configure internal trusted host allowlist', 'Configurer la liste des hôtes internes de confiance'),
      explainText: L(
        'Maintains a managed list of internal hostnames distributed to workstations for corporate tooling.',
        'Gère une liste de noms d’hôtes internes distribuée aux postes de travail.'
      ),
      supportedOn: L('Windows 10 / 11 managed clients', 'Clients gérés Windows 10 / 11'),
      sourceFile: 'CustomCorp.admx',
      key: 'SOFTWARE\\Policies\\Corp\\Security',
      elements: [
        {
          kind: 'list',
          id: 'TrustedHostsList',
          key: 'SOFTWARE\\Policies\\Corp\\Security\\TrustedHosts',
          label: L('Allowed internal hostnames:', 'Noms d’hôtes internes autorisés :'),
          valuePrefix: 'Host',
          additive: false,
        },
      ],
    },
    {
      id: 'Corp:LogonBannerNotes',
      name: 'LogonBannerNotes',
      namespace: 'Corp',
      policyClass: 'Machine',
      categoryId: 'Corp:CustomBaseline',
      displayName: L('Compliance footer lines', 'Lignes de pied de page de conformité'),
      explainText: L(
        'Stores multi-line compliance contact information read by the internal workstation agent.',
        'Stocke les informations de contact de conformité sur plusieurs lignes.'
      ),
      supportedOn: L('Windows 10 / 11 managed clients', 'Clients gérés Windows 10 / 11'),
      sourceFile: 'CustomCorp.admx',
      key: 'SOFTWARE\\Policies\\Corp\\Compliance',
      elements: [
        {
          kind: 'multiText',
          id: 'FooterLines',
          valueName: 'ContactLines',
          label: L('Contact lines (one per line):', 'Lignes de contact (une par ligne) :'),
        },
      ],
    },
    // User Configuration — Control Panel / Personalization
    {
      id: 'Windows:NoControlPanel',
      name: 'NoControlPanel',
      namespace: 'Windows',
      policyClass: 'User',
      categoryId: 'Windows:ControlPanel',
      displayName: L('Prohibit access to Control Panel and PC settings', 'Interdire l’accès au Panneau de configuration et aux Paramètres'),
      explainText: L(
        'Disables all Control Panel programs and the Windows Settings application for the user.',
        'Désactive tous les programmes du Panneau de configuration et l’application Paramètres.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'ControlPanel.admx',
      key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer',
      valueName: 'NoControlPanel',
      enabledValue: { type: 'decimal', value: '1' },
      disabledValue: { type: 'decimal', value: '0' },
      elements: [],
    },
    {
      id: 'Windows:NoRun',
      name: 'NoRun',
      namespace: 'Windows',
      policyClass: 'User',
      categoryId: 'Windows:ControlPanel',
      displayName: L('Remove Run menu from Start Menu', 'Supprimer la commande Exécuter du menu Démarrer'),
      explainText: L(
        'Removes the Run command from the Start menu and prevents users from launching Win+R dialogs.',
        'Supprime la commande Exécuter du menu Démarrer et bloque le raccourci Win+R.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'WindowsExplorer.admx',
      key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer',
      valueName: 'NoRun',
      enabledValue: { type: 'decimal', value: '1' },
      disabledValue: { type: 'decimal', value: '0' },
      elements: [],
    },
    {
      id: 'Windows:DisableCMD',
      name: 'DisableCMD',
      namespace: 'Windows',
      policyClass: 'User',
      categoryId: 'Windows:System',
      displayName: L('Prevent access to the command prompt', 'Empêcher l’accès à l’invite de commandes'),
      explainText: L(
        'Prevents users from running the interactive command prompt (cmd.exe) and optionally blocks batch script processing.',
        'Empêche les utilisateurs d’exécuter l’invite de commandes (cmd.exe).'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'System.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\System',
      valueName: 'DisableCMD',
      enabledValue: { type: 'decimal', value: '1' },
      disabledValue: { type: 'decimal', value: '0' },
      elements: [
        {
          kind: 'enum',
          id: 'DisableCmdMode',
          valueName: 'DisableCMD',
          label: L('Disable command prompt script processing also?', 'Désactiver aussi le traitement des scripts ?'),
          defaultIndex: 1,
          items: [
            { displayName: L('No (interactive only)', 'Non (interactif uniquement)'), value: { type: 'decimal', value: '2' } },
            { displayName: L('Yes (block interactive & scripts)', 'Oui (bloquer interactif et scripts)'), value: { type: 'decimal', value: '1' } },
          ],
        },
      ],
    },
    {
      id: 'Windows:ScreenSaveTimeOut',
      name: 'ScreenSaveTimeOut',
      namespace: 'Windows',
      policyClass: 'User',
      categoryId: 'Windows:Personalization',
      displayName: L('Screen saver timeout', 'Délai de l’écran de veille'),
      explainText: L(
        'Specifies how much user idle time (in seconds) must elapse before the screen saver is launched.',
        'Spécifie la durée d’inactivité (en secondes) avant le lancement de l’écran de veille.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'ControlPanel.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop',
      elements: [
        {
          kind: 'decimal',
          id: 'ScreenSaveTimeoutSeconds',
          valueName: 'ScreenSaveTimeOut',
          label: L('Seconds:', 'Secondes :'),
          minValue: 0,
          maxValue: 86400,
          defaultValue: 600,
          spinStep: 60,
          storeAsText: true,
        },
      ],
    },
    {
      id: 'Windows:ScreenSaverIsSecure',
      name: 'ScreenSaverIsSecure',
      namespace: 'Windows',
      policyClass: 'User',
      categoryId: 'Windows:Personalization',
      displayName: L('Password protect the screen saver', 'Protéger l’écran de veille par mot de passe'),
      explainText: L(
        'Determines whether screen savers used on the computer require the user’s password to unlock when resuming.',
        'Détermine si l’écran de veille exige un mot de passe pour déverrouiller la session.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'ControlPanel.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop',
      valueName: 'ScreenSaverIsSecure',
      enabledValue: { type: 'string', value: '1' },
      disabledValue: { type: 'string', value: '0' },
      elements: [],
    },
    {
      id: 'Windows:DesktopWallpaper',
      name: 'DesktopWallpaper',
      namespace: 'Windows',
      policyClass: 'User',
      categoryId: 'Windows:Personalization',
      displayName: L('Desktop Wallpaper', 'Papier peint du Bureau'),
      explainText: L(
        'Specifies the corporate desktop background image from a UNC share or local path and prevents users from changing it.',
        'Spécifie l’image d’arrière-plan du Bureau depuis un partage UNC ou un chemin local.'
      ),
      supportedOn: L('At least Windows 10', 'Windows 10 minimum'),
      sourceFile: 'ControlPanel.admx',
      key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
      elements: [
        {
          kind: 'text',
          id: 'WallpaperPath',
          valueName: 'Wallpaper',
          label: L('Wallpaper Name (UNC or local path):', 'Chemin du papier peint (UNC ou local) :'),
          required: true,
          defaultValue: '\\\\dc01\\netlogon\\wallpaper.jpg',
        },
        {
          kind: 'enum',
          id: 'WallpaperStyle',
          valueName: 'WallpaperStyle',
          label: L('Wallpaper Style:', 'Style :'),
          defaultIndex: 2,
          items: [
            { displayName: L('Center', 'Centrer'), value: { type: 'string', value: '0' } },
            { displayName: L('Tile', 'Mosaïque'), value: { type: 'string', value: '1' } },
            { displayName: L('Fill', 'Remplir'), value: { type: 'string', value: '4' } },
            { displayName: L('Fit', 'Ajuster'), value: { type: 'string', value: '3' } },
          ],
        },
      ],
    },
    // Microsoft Edge (User)
    {
      id: 'Edge:HomepageLocation',
      name: 'HomepageLocation',
      namespace: 'Edge',
      policyClass: 'User',
      categoryId: 'Windows:Edge',
      displayName: L('Configure the home page URL', 'Configurer l’URL de la page d’accueil'),
      explainText: L(
        'Sets the default home page opened when clicking the Home button in Microsoft Edge.',
        'Définit la page d’accueil ouverte par défaut dans Microsoft Edge.'
      ),
      supportedOn: L('Microsoft Edge 77 or later', 'Microsoft Edge 77 ou supérieur'),
      sourceFile: 'MSEdge.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Edge',
      elements: [
        {
          kind: 'text',
          id: 'HomepageUrl',
          valueName: 'HomepageLocation',
          label: L('Home page URL:', 'URL de la page d’accueil :'),
          required: true,
          defaultValue: 'https://intranet.example.com',
        },
      ],
    },
    {
      id: 'Edge:RestoreOnStartup',
      name: 'RestoreOnStartup',
      namespace: 'Edge',
      policyClass: 'User',
      categoryId: 'Windows:Edge',
      displayName: L('Action to take on startup', 'Action à effectuer au démarrage'),
      explainText: L(
        'Controls which tabs Microsoft Edge opens automatically when a user launches the browser.',
        'Contrôle les onglets ouverts automatiquement par Microsoft Edge au démarrage.'
      ),
      supportedOn: L('Microsoft Edge 77 or later', 'Microsoft Edge 77 ou supérieur'),
      sourceFile: 'MSEdge.admx',
      key: 'SOFTWARE\\Policies\\Microsoft\\Edge',
      elements: [
        {
          kind: 'enum',
          id: 'RestoreAction',
          valueName: 'RestoreOnStartup',
          label: L('Startup action:', 'Action au démarrage :'),
          defaultIndex: 1,
          items: [
            { displayName: L('Restore the last session', 'Restaurer la dernière session'), value: { type: 'decimal', value: '1' } },
            { displayName: L('Open a list of URLs', 'Ouvrir une liste d’URL'), value: { type: 'decimal', value: '4' } },
            { displayName: L('Open New Tab page', 'Ouvrir une page Nouvel onglet'), value: { type: 'decimal', value: '5' } },
          ],
        },
      ],
    },
  ];

  return {
    source: 'simulator',
    targetDir,
    availableLanguages,
    selectedLanguage,
    categories: categories.sort((a, b) => a.displayName.localeCompare(b.displayName, undefined, { sensitivity: 'base' })),
    policies: policies.sort((a, b) => a.displayName.localeCompare(b.displayName, undefined, { sensitivity: 'base' })),
    warnings: [],
    fileCount: 8,
    loadedAt: new Date().toISOString(),
  };
}
