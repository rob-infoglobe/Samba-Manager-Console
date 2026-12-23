export interface ParsedSmbEntry {
  key: string;
  normalizedKey: string;
  value: string;
  lineIndex: number;
}

export interface ParsedSmbSection {
  name: string;
  headerLineIndex: number;
  endLineIndex: number;
  entries: ParsedSmbEntry[];
}

export function normalizeOptionKey(key: string): string {
  return key.trim().toLowerCase().replace(/\s+/g, ' ');
}

export function parseSmbConfSections(raw: string): ParsedSmbSection[] {
  const lines = raw.split(/\r?\n/);
  const sections: ParsedSmbSection[] = [];
  let current: ParsedSmbSection | null = null;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

    const sectionMatch = trimmed.match(/^\[([^\]]+)\]$/);
    if (sectionMatch) {
      if (current) {
        current.endLineIndex = i;
        sections.push(current);
      }
      current = {
        name: sectionMatch[1].trim(),
        headerLineIndex: i,
        endLineIndex: lines.length,
        entries: [],
      };
      continue;
    }

    if (!current) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const value = trimmed.slice(eqIdx + 1).trim();
    if (!key) continue;
    current.entries.push({
      key,
      normalizedKey: normalizeOptionKey(key),
      value,
      lineIndex: i,
    });
  }

  if (current) {
    current.endLineIndex = lines.length;
    sections.push(current);
  }

  return sections;
}

export function upsertSmbConfOption(
  raw: string,
  sectionName: string,
  optionKey: string,
  optionValue: string
): string {
  const lines = raw.split(/\r?\n/);
  const sections = parseSmbConfSections(raw);
  const normSection = sectionName.trim().toLowerCase();
  const normKey = normalizeOptionKey(optionKey);
  const cleanKey = optionKey.trim();
  const cleanValue = optionValue.trim();

  const target = sections.find((s) => s.name.toLowerCase() === normSection);
  const formatted =
    normSection === 'global' ? `    ${cleanKey} = ${cleanValue}` : `    ${cleanKey} = ${cleanValue}`;

  if (!target) {
    const trimmedRaw = raw.replace(/\s+$/, '');
    const prefix = trimmedRaw ? `${trimmedRaw}\n\n` : '';
    return `${prefix}[${sectionName.trim()}]\n${formatted}\n`;
  }

  const existing = target.entries.find((e) => e.normalizedKey === normKey);
  if (existing) {
    const indentMatch = lines[existing.lineIndex].match(/^(\s*)/);
    const indent = indentMatch ? indentMatch[1] : '    ';
    lines[existing.lineIndex] = `${indent}${existing.key} = ${cleanValue}`;
    return lines.join('\n');
  }

  // Insert right after last non-empty entry in the section (before trailing blank lines)
  let insertAt = target.endLineIndex;
  while (insertAt > target.headerLineIndex + 1 && lines[insertAt - 1].trim() === '') {
    insertAt--;
  }
  lines.splice(insertAt, 0, formatted);
  return lines.join('\n');
}

export function removeSmbConfOption(raw: string, sectionName: string, optionKey: string): string {
  const lines = raw.split(/\r?\n/);
  const sections = parseSmbConfSections(raw);
  const normSection = sectionName.trim().toLowerCase();
  const normKey = normalizeOptionKey(optionKey);
  const target = sections.find((s) => s.name.toLowerCase() === normSection);
  if (!target) return raw;

  const existing = target.entries.find((e) => e.normalizedKey === normKey);
  if (!existing) return raw;

  lines.splice(existing.lineIndex, 1);
  return lines.join('\n');
}

export function addSmbConfSection(raw: string, sectionName: string): string {
  const cleanName = sectionName.trim().replace(/[\[\]]/g, '');
  if (!cleanName) return raw;
  const sections = parseSmbConfSections(raw);
  if (sections.some((s) => s.name.toLowerCase() === cleanName.toLowerCase())) return raw;
  const trimmedRaw = raw.replace(/\s+$/, '');
  const prefix = trimmedRaw ? `${trimmedRaw}\n\n` : '';
  return `${prefix}[${cleanName}]\n`;
}

export function isOptionApplicableToSection(
  scope: 'G' | 'S' | 'G/S',
  sectionName: string
): boolean {
  const isGlobal = sectionName.trim().toLowerCase() === 'global';
  if (isGlobal || scope === 'G/S') return true;
  // In Samba, share (S) parameters can also be set in [global] as defaults,
  // while global (G) parameters only belong in [global].
  return scope === 'S';
}
