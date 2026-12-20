import type {
  AdmxCategory,
  AdmxElement,
  AdmxListItem,
  AdmxPolicyDefinition,
  AdmxRegistryValue,
  GpoPolicyScope,
  GpoRegistryEntry,
  GpoRegistryValueType,
} from './types.ts';

export type PolicyConfigState = 'not_configured' | 'enabled' | 'disabled' | 'custom';

export type AdmxListElementRow = { key: string; value: string };

export type AdmxElementValue =
  | boolean
  | string
  | number
  | string[]
  | AdmxListElementRow[];

export type AdmxElementValuesMap = Record<string, AdmxElementValue>;

export interface ResolvedPolicyState {
  state: PolicyConfigState;
  elementValues: AdmxElementValuesMap;
  matchedEntryIds: string[];
  reason?: string;
}

export interface AdmxCategoryTreeNode extends AdmxCategory {
  children: AdmxCategoryTreeNode[];
  directPolicies: AdmxPolicyDefinition[];
  totalPolicies: number;
  configuredCount: number;
}

function normKey(key: string): string {
  return key.trim().replace(/^\\+/, '').replace(/\\+$/, '').toLowerCase();
}

function normName(name: string): string {
  return name.trim().toLowerCase();
}

function makeEntryKey(key: string, valueName: string): string {
  return `${normKey(key)}::${normName(valueName)}`;
}

function makeClientEntryId(prefix = 'admx'): string {
  return `${prefix}-${Math.random().toString(36).slice(2, 10)}`;
}

export function policyMatchesScope(policy: AdmxPolicyDefinition, scope: GpoPolicyScope): boolean {
  if (policy.policyClass === 'Both') return true;
  return scope === 'computer' ? policy.policyClass === 'Machine' : policy.policyClass === 'User';
}

function registryValueMatchesEntry(expected: AdmxRegistryValue, entry: GpoRegistryEntry | undefined): boolean {
  if (expected.type === 'none') return true;
  if (expected.type === 'delete') return Boolean(entry?.deleteValue);
  if (!entry || entry.deleteValue) return false;
  if (expected.type === 'decimal') {
    if (entry.type !== 'REG_DWORD' && entry.type !== 'REG_QWORD') return false;
    return Number(entry.data) === Number(expected.value);
  }
  // string
  if (entry.type !== 'REG_SZ' && entry.type !== 'REG_EXPAND_SZ') return false;
  return entry.data === expected.value;
}

function admxValToEntrySpec(
  key: string,
  valueName: string,
  val: AdmxRegistryValue
): Omit<GpoRegistryEntry, 'id'> | null {
  if (val.type === 'none') return null;
  if (val.type === 'delete') {
    return { key, valueName, type: 'REG_SZ', data: '', deleteValue: true };
  }
  if (val.type === 'decimal') {
    return { key, valueName, type: 'REG_DWORD', data: String(Number(val.value) || 0) };
  }
  return { key, valueName, type: 'REG_SZ', data: val.value };
}

function listItemToEntrySpec(item: AdmxListItem): Omit<GpoRegistryEntry, 'id'> | null {
  return admxValToEntrySpec(item.key, item.valueName, item.value);
}

/**
 * Returns every (key, valueName) pair statically owned by a policy definition
 * plus a list of subkey paths owned by `list` elements.
 */
export function getPolicyOwnership(policy: AdmxPolicyDefinition): {
  exactKeys: Set<string>;
  listKeyPrefixes: string[];
} {
  const exactKeys = new Set<string>();
  const listKeyPrefixes: string[] = [];

  if (policy.valueName) {
    exactKeys.add(makeEntryKey(policy.key, policy.valueName));
  }
  for (const item of policy.enabledList || []) {
    exactKeys.add(makeEntryKey(item.key, item.valueName));
  }
  for (const item of policy.disabledList || []) {
    exactKeys.add(makeEntryKey(item.key, item.valueName));
  }
  for (const el of policy.elements) {
    if (el.kind === 'list') {
      listKeyPrefixes.push(normKey(el.key));
    } else {
      const k = el.key || policy.key;
      exactKeys.add(makeEntryKey(k, el.valueName));
      if (el.kind === 'boolean') {
        for (const item of [...(el.trueList || []), ...(el.falseList || [])]) {
          exactKeys.add(makeEntryKey(item.key, item.valueName));
        }
      } else if (el.kind === 'enum') {
        for (const opt of el.items) {
          for (const item of opt.valueList || []) {
            exactKeys.add(makeEntryKey(item.key, item.valueName));
          }
        }
      }
    }
  }

  return { exactKeys, listKeyPrefixes };
}

export function getDefaultElementValues(policy: AdmxPolicyDefinition): AdmxElementValuesMap {
  const defaults: AdmxElementValuesMap = {};
  for (const el of policy.elements) {
    if (el.kind === 'boolean') {
      defaults[el.id] = Boolean(el.defaultChecked);
    } else if (el.kind === 'decimal' || el.kind === 'longDecimal') {
      defaults[el.id] = el.defaultValue !== undefined ? String(el.defaultValue) : String(el.minValue ?? 0);
    } else if (el.kind === 'text') {
      defaults[el.id] = el.defaultValue ?? '';
    } else if (el.kind === 'multiText') {
      defaults[el.id] = el.defaultValue ? [...el.defaultValue] : [];
    } else if (el.kind === 'enum') {
      const idx =
        el.defaultIndex !== undefined && el.defaultIndex >= 0 && el.defaultIndex < el.items.length
          ? el.defaultIndex
          : 0;
      defaults[el.id] = idx;
    } else if (el.kind === 'list') {
      defaults[el.id] = [];
    }
  }
  return defaults;
}

/**
 * Infers a policy's current state (Not Configured, Enabled, Disabled, or Custom/Partial)
 * and decodes all element values from the scope's Registry.pol entries.
 */
export function resolvePolicyState(
  policy: AdmxPolicyDefinition,
  entries: GpoRegistryEntry[]
): ResolvedPolicyState {
  const entryMap = new Map<string, GpoRegistryEntry>();
  for (const e of entries) {
    entryMap.set(makeEntryKey(e.key, e.valueName), e);
  }

  const ownership = getPolicyOwnership(policy);
  const matchedEntries: GpoRegistryEntry[] = [];
  for (const e of entries) {
    const ek = makeEntryKey(e.key, e.valueName);
    const kNorm = normKey(e.key);
    if (ownership.exactKeys.has(ek) || ownership.listKeyPrefixes.some((lp) => kNorm === lp)) {
      matchedEntries.push(e);
    }
  }

  const elementValues = getDefaultElementValues(policy);
  const matchedEntryIds = matchedEntries.map((e) => e.id);

  if (matchedEntries.length === 0) {
    return { state: 'not_configured', elementValues, matchedEntryIds };
  }

  // Decode elements regardless so admins see current values even if Custom/Partial
  let allElementsValid = true;
  let anyElementMatched = false;

  for (const el of policy.elements) {
    if (el.kind === 'list') {
      const listKeyNorm = normKey(el.key);
      const listEntries = entries.filter(
        (e) => normKey(e.key) === listKeyNorm && !e.deleteValue && !e.valueName.toLowerCase().startsWith('**delvals')
      );
      if (listEntries.length > 0) {
        anyElementMatched = true;
        elementValues[el.id] = listEntries.map((e) => ({
          key: e.valueName,
          value: e.data,
        }));
      }
      continue;
    }

    const ek = makeEntryKey(el.key || policy.key, el.valueName);
    const entry = entryMap.get(ek);
    if (!entry) continue;
    anyElementMatched = true;

    if (el.kind === 'boolean') {
      const tVal = el.trueValue || { type: 'decimal', value: '1' };
      const fVal = el.falseValue || { type: 'decimal', value: '0' };
      if (registryValueMatchesEntry(tVal, entry)) {
        elementValues[el.id] = true;
      } else if (registryValueMatchesEntry(fVal, entry)) {
        elementValues[el.id] = false;
      } else {
        allElementsValid = false;
      }
    } else if (el.kind === 'decimal' || el.kind === 'longDecimal') {
      if (entry.deleteValue) {
        allElementsValid = false;
      } else if (el.storeAsText) {
        const n = Number(entry.data);
        if (entry.type === 'REG_SZ' && Number.isFinite(n)) elementValues[el.id] = entry.data;
        else allElementsValid = false;
      } else if (entry.type === 'REG_DWORD' || entry.type === 'REG_QWORD') {
        elementValues[el.id] = entry.data;
      } else {
        allElementsValid = false;
      }
    } else if (el.kind === 'text') {
      if (!entry.deleteValue && (entry.type === 'REG_SZ' || entry.type === 'REG_EXPAND_SZ')) {
        elementValues[el.id] = entry.data;
      } else {
        allElementsValid = false;
      }
    } else if (el.kind === 'multiText') {
      if (!entry.deleteValue && entry.type === 'REG_MULTI_SZ') {
        elementValues[el.id] = entry.data ? entry.data.split(/\r?\n/).filter((l) => l.length > 0) : [];
      } else {
        allElementsValid = false;
      }
    } else if (el.kind === 'enum') {
      const matchIdx = el.items.findIndex((opt) => registryValueMatchesEntry(opt.value, entry));
      if (matchIdx >= 0) {
        elementValues[el.id] = matchIdx;
      } else {
        allElementsValid = false;
      }
    }
  }

  // Check primary policy value + lists
  const primaryEntry = policy.valueName ? entryMap.get(makeEntryKey(policy.key, policy.valueName)) : undefined;
  // Special case: some ADMX policies (like DisableCMD) share valueName between primary and an enum element
  const primarySharedWithElement =
    Boolean(policy.valueName) &&
    policy.elements.some(
      (el) =>
        el.kind !== 'list' &&
        normKey(el.key || policy.key) === normKey(policy.key) &&
        normName(el.valueName) === normName(policy.valueName!)
    );

  const checkDisabledMatch = (): boolean => {
    const disVal = policy.disabledValue ?? (policy.valueName ? { type: 'decimal', value: '0' } : undefined);
    if (policy.valueName && disVal) {
      if (!registryValueMatchesEntry(disVal, primaryEntry)) return false;
    }
    if (policy.disabledList && policy.disabledList.length > 0) {
      for (const item of policy.disabledList) {
        if (!registryValueMatchesEntry(item.value, entryMap.get(makeEntryKey(item.key, item.valueName)))) {
          return false;
        }
      }
    }
    // If policy only has elements and no explicit disabledValue/list, Disabled is normally represented by **del. on elements
    if (!policy.valueName && (!policy.disabledList || policy.disabledList.length === 0)) {
      if (policy.elements.length === 0) return false;
      const nonListEls = policy.elements.filter((el) => el.kind !== 'list');
      if (nonListEls.length === 0) return false;
      return nonListEls.every((el) => {
        const e = entryMap.get(makeEntryKey(el.key || policy.key, el.valueName));
        return Boolean(e?.deleteValue);
      });
    }
    // When disabled, we should not also have extra enabled-only element values unless shared
    return matchedEntries.length > 0;
  };

  const checkEnabledMatch = (): boolean => {
    const enVal = policy.enabledValue ?? (policy.valueName ? { type: 'decimal', value: '1' } : undefined);
    if (policy.valueName && enVal && !primarySharedWithElement) {
      if (!registryValueMatchesEntry(enVal, primaryEntry)) return false;
    }
    if (policy.enabledList && policy.enabledList.length > 0) {
      for (const item of policy.enabledList) {
        if (!registryValueMatchesEntry(item.value, entryMap.get(makeEntryKey(item.key, item.valueName)))) {
          return false;
        }
      }
    }
    if (!policy.valueName && (!policy.enabledList || policy.enabledList.length === 0)) {
      return anyElementMatched && allElementsValid;
    }
    return allElementsValid;
  };

  if (primarySharedWithElement) {
    if (checkEnabledMatch() && anyElementMatched) {
      return { state: 'enabled', elementValues, matchedEntryIds };
    }
    if (checkDisabledMatch()) {
      return { state: 'disabled', elementValues, matchedEntryIds };
    }
  } else {
    if (checkEnabledMatch()) {
      return { state: 'enabled', elementValues, matchedEntryIds };
    }
    if (checkDisabledMatch()) {
      return { state: 'disabled', elementValues, matchedEntryIds };
    }
  }

  return {
    state: 'custom',
    elementValues,
    matchedEntryIds,
    reason: 'One or more registry values were edited externally or differ from the template definition.',
  };
}

/**
 * Compiles a policy state change into an updated Registry.pol entries array
 * without modifying entries owned by any other policy.
 */
export function applyPolicyStateToEntries(
  entries: GpoRegistryEntry[],
  policy: AdmxPolicyDefinition,
  targetState: 'not_configured' | 'enabled' | 'disabled',
  elementValues: AdmxElementValuesMap
): GpoRegistryEntry[] {
  const ownership = getPolicyOwnership(policy);
  // Strip all existing entries belonging to this policy
  const remaining = entries.filter((e) => {
    const ek = makeEntryKey(e.key, e.valueName);
    const kNorm = normKey(e.key);
    if (ownership.exactKeys.has(ek)) return false;
    if (ownership.listKeyPrefixes.some((lp) => kNorm === lp)) return false;
    return true;
  });

  if (targetState === 'not_configured') {
    return remaining;
  }

  const additions = new Map<string, GpoRegistryEntry>();
  const put = (spec: Omit<GpoRegistryEntry, 'id'> | null) => {
    if (!spec) return;
    const dedupe = makeEntryKey(spec.key, spec.valueName);
    additions.set(dedupe, {
      id: makeClientEntryId('admx'),
      ...spec,
    });
  };

  if (targetState === 'disabled') {
    const disVal = policy.disabledValue ?? (policy.valueName ? { type: 'decimal' as const, value: '0' } : undefined);
    if (policy.valueName && disVal) {
      put(admxValToEntrySpec(policy.key, policy.valueName, disVal));
    }
    for (const item of policy.disabledList || []) {
      put(listItemToEntrySpec(item));
    }
    // If the policy has no primary valueName or disabledList, write explicit delete markers for its elements
    if (!policy.valueName && (!policy.disabledList || policy.disabledList.length === 0)) {
      for (const el of policy.elements) {
        if (el.kind === 'list') continue;
        put({ key: el.key || policy.key, valueName: el.valueName, type: 'REG_SZ', data: '', deleteValue: true });
      }
    }
    return [...remaining, ...additions.values()];
  }

  // targetState === 'enabled'
  const enVal = policy.enabledValue ?? (policy.valueName ? { type: 'decimal' as const, value: '1' } : undefined);
  if (policy.valueName && enVal) {
    put(admxValToEntrySpec(policy.key, policy.valueName, enVal));
  }
  for (const item of policy.enabledList || []) {
    put(listItemToEntrySpec(item));
  }

  for (const el of policy.elements) {
    const val = elementValues[el.id];
    const targetKey = el.key || policy.key;

    if (el.kind === 'boolean') {
      const checked = Boolean(val);
      const regVal = checked
        ? el.trueValue || { type: 'decimal', value: '1' }
        : el.falseValue || { type: 'decimal', value: '0' };
      put(admxValToEntrySpec(targetKey, el.valueName, regVal));
      const extraList = checked ? el.trueList : el.falseList;
      for (const item of extraList || []) {
        put(listItemToEntrySpec(item));
      }
    } else if (el.kind === 'decimal' || el.kind === 'longDecimal') {
      const raw = String(val ?? el.defaultValue ?? el.minValue ?? 0).trim();
      const num = Number(raw);
      if (Number.isFinite(num)) {
        const regType: GpoRegistryValueType = el.storeAsText
          ? 'REG_SZ'
          : el.kind === 'longDecimal' && num > 0xffffffff
            ? 'REG_QWORD'
            : 'REG_DWORD';
        put({
          key: targetKey,
          valueName: el.valueName,
          type: regType,
          data: String(Math.max(0, Math.trunc(num))),
        });
      }
    } else if (el.kind === 'text') {
      const str = String(val ?? '');
      if (str || el.required) {
        put({
          key: targetKey,
          valueName: el.valueName,
          type: el.expandable ? 'REG_EXPAND_SZ' : 'REG_SZ',
          data: str,
        });
      }
    } else if (el.kind === 'multiText') {
      const lines = Array.isArray(val)
        ? (val as string[]).map((s) => String(s)).filter((s) => s.trim().length > 0)
        : String(val ?? '')
            .split(/\r?\n/)
            .filter((s) => s.trim().length > 0);
      if (lines.length > 0 || el.required) {
        put({
          key: targetKey,
          valueName: el.valueName,
          type: 'REG_MULTI_SZ',
          data: lines.join('\n'),
        });
      }
    } else if (el.kind === 'enum') {
      const idx = typeof val === 'number' ? val : Number(val ?? el.defaultIndex ?? 0);
      const opt = el.items[idx] || el.items[0];
      if (opt) {
        put(admxValToEntrySpec(targetKey, el.valueName, opt.value));
        for (const item of opt.valueList || []) {
          put(listItemToEntrySpec(item));
        }
      }
    } else if (el.kind === 'list') {
      const rows = Array.isArray(val) ? (val as AdmxListElementRow[]) : [];
      rows.forEach((row, idx) => {
        const cleanVal = String(row.value ?? '').trim();
        const explicitKey = el.explicitValue
          ? String(row.key ?? '').trim()
          : el.valuePrefix
            ? `${el.valuePrefix}${idx + 1}`
            : String(idx + 1);
        if (!explicitKey) return;
        if (el.explicitValue && !cleanVal) return;
        put({
          key: el.key,
          valueName: explicitKey,
          type: el.expandable ? 'REG_EXPAND_SZ' : 'REG_SZ',
          data: el.explicitValue ? cleanVal : cleanVal || explicitKey,
        });
      });
    }
  }

  return [...remaining, ...additions.values()];
}

export function validatePolicyElements(
  policy: AdmxPolicyDefinition,
  elementValues: AdmxElementValuesMap
): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const el of policy.elements) {
    const val = elementValues[el.id];
    if (el.kind === 'decimal' || el.kind === 'longDecimal') {
      const raw = String(val ?? '').trim();
      if (!raw) {
        if (el.required) errors[el.id] = 'This numeric value is required.';
        continue;
      }
      const n = Number(raw);
      if (!Number.isFinite(n) || !Number.isInteger(n)) {
        errors[el.id] = 'Enter a whole number.';
        continue;
      }
      if (el.minValue !== undefined && n < el.minValue) {
        errors[el.id] = `Must be at least ${el.minValue}.`;
      } else if (el.maxValue !== undefined && n > el.maxValue) {
        errors[el.id] = `Must be at most ${el.maxValue}.`;
      } else if (el.kind === 'decimal' && (n < 0 || n > 0xffffffff)) {
        errors[el.id] = 'Must be between 0 and 4294967295.';
      }
    } else if (el.kind === 'text') {
      const s = String(val ?? '');
      if (el.required && !s.trim()) {
        errors[el.id] = 'This field is required.';
      } else if (el.maxLength !== undefined && s.length > el.maxLength) {
        errors[el.id] = `Maximum length is ${el.maxLength} characters.`;
      }
    } else if (el.kind === 'multiText') {
      const lines = Array.isArray(val) ? (val as string[]).filter((l) => l.trim()) : [];
      if (el.required && lines.length === 0) {
        errors[el.id] = 'Enter at least one line.';
      }
    } else if (el.kind === 'list') {
      const rows = Array.isArray(val) ? (val as AdmxListElementRow[]) : [];
      if (el.required && rows.length === 0) {
        errors[el.id] = 'Add at least one item.';
        continue;
      }
      if (el.explicitValue) {
        const seenKeys = new Set<string>();
        for (const r of rows) {
          const k = r.key.trim().toLowerCase();
          if (!k) {
            errors[el.id] = 'Each item must have a value name.';
            break;
          }
          if (seenKeys.has(k)) {
            errors[el.id] = `Duplicate item name "${r.key.trim()}".`;
            break;
          }
          seenKeys.add(k);
        }
      }
    }
  }
  return errors;
}

export function previewPolicyWrites(
  policy: AdmxPolicyDefinition,
  targetState: 'not_configured' | 'enabled' | 'disabled',
  elementValues: AdmxElementValuesMap
): Array<{ key: string; valueName: string; type: string; data: string; deleteValue?: boolean }> {
  if (targetState === 'not_configured') {
    const out: Array<{ key: string; valueName: string; type: string; data: string; deleteValue?: boolean }> = [];
    if (policy.valueName) {
      out.push({ key: policy.key, valueName: policy.valueName, type: 'REMOVE', data: '(removed from Registry.pol)' });
    }
    for (const el of policy.elements) {
      if (el.kind === 'list') {
        out.push({ key: el.key, valueName: '*', type: 'REMOVE', data: '(all list items removed)' });
      } else {
        out.push({
          key: el.key || policy.key,
          valueName: el.valueName,
          type: 'REMOVE',
          data: '(removed from Registry.pol)',
        });
      }
    }
    return out;
  }
  return applyPolicyStateToEntries([], policy, targetState, elementValues).map((e) => ({
    key: e.key,
    valueName: e.deleteValue ? `**del.${e.valueName}` : e.valueName,
    type: e.type,
    data: e.deleteValue ? '(delete on client)' : e.data.replace(/\n/g, ', '),
    deleteValue: e.deleteValue,
  }));
}

export function getUnmappedEntries(
  entries: GpoRegistryEntry[],
  policies: AdmxPolicyDefinition[],
  scope: GpoPolicyScope
): GpoRegistryEntry[] {
  const claimedExact = new Set<string>();
  const claimedListPrefixes: string[] = [];

  for (const policy of policies) {
    if (!policyMatchesScope(policy, scope)) continue;
    const own = getPolicyOwnership(policy);
    for (const k of own.exactKeys) claimedExact.add(k);
    for (const lp of own.listKeyPrefixes) claimedListPrefixes.push(lp);
  }

  return entries.filter((e) => {
    const ek = makeEntryKey(e.key, e.valueName);
    const kNorm = normKey(e.key);
    if (claimedExact.has(ek)) return false;
    if (claimedListPrefixes.some((lp) => kNorm === lp)) return false;
    return true;
  });
}

export function buildCategoryTreeForScope(
  categories: AdmxCategory[],
  policies: AdmxPolicyDefinition[],
  scope: GpoPolicyScope,
  entries: GpoRegistryEntry[]
): {
  roots: AdmxCategoryTreeNode[];
  nodeMap: Map<string, AdmxCategoryTreeNode>;
  stateMap: Map<string, ResolvedPolicyState>;
  totalConfigured: number;
} {
  const stateMap = new Map<string, ResolvedPolicyState>();
  const directMap = new Map<string, AdmxPolicyDefinition[]>();

  for (const p of policies) {
    if (!policyMatchesScope(p, scope)) continue;
    const resolved = resolvePolicyState(p, entries);
    stateMap.set(p.id, resolved);
    const list = directMap.get(p.categoryId) || [];
    list.push(p);
    directMap.set(p.categoryId, list);
  }

  const nodeMap = new Map<string, AdmxCategoryTreeNode>();
  for (const c of categories) {
    nodeMap.set(c.id, {
      ...c,
      children: [],
      directPolicies: (directMap.get(c.id) || []).sort((a, b) =>
        a.displayName.localeCompare(b.displayName, undefined, { sensitivity: 'base' })
      ),
      totalPolicies: 0,
      configuredCount: 0,
    });
  }

  const rawRoots: AdmxCategoryTreeNode[] = [];
  for (const node of nodeMap.values()) {
    if (node.parentId && nodeMap.has(node.parentId) && node.parentId !== node.id) {
      nodeMap.get(node.parentId)!.children.push(node);
    } else {
      rawRoots.push(node);
    }
  }

  const pruneAndCount = (node: AdmxCategoryTreeNode): boolean => {
    node.children = node.children
      .filter((ch) => pruneAndCount(ch))
      .sort((a, b) => a.displayName.localeCompare(b.displayName, undefined, { sensitivity: 'base' }));

    let total = node.directPolicies.length;
    let configured = node.directPolicies.filter((p) => {
      const s = stateMap.get(p.id)?.state;
      return s && s !== 'not_configured';
    }).length;

    for (const ch of node.children) {
      total += ch.totalPolicies;
      configured += ch.configuredCount;
    }

    node.totalPolicies = total;
    node.configuredCount = configured;
    return total > 0;
  };

  const roots = rawRoots
    .filter((r) => pruneAndCount(r))
    .sort((a, b) => a.displayName.localeCompare(b.displayName, undefined, { sensitivity: 'base' }));

  const totalConfigured = roots.reduce((acc, r) => acc + r.configuredCount, 0);
  return { roots, nodeMap, stateMap, totalConfigured };
}
