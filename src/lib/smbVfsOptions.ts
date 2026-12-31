import type { SmbConfOptionDoc } from '../types.ts';

export const VFS_SHADOW_COPY2_URL =
  'https://www.samba.org/samba/docs/current/man-html/vfs_shadow_copy2.8.html';

export const VFS_OPTION_DOCS: SmbConfOptionDoc[] = [
  {
    name: 'shadow:mountpoint',
    normalizedName: 'shadow:mountpoint',
    scope: 'S',
    anchorId: 'SHADOW_MOUNTPOINT',
    url: `${VFS_SHADOW_COPY2_URL}#id2`,
    defaultValue: 'No default',
    examples: ['shadow:mountpoint = /mnt/kls-filestore'],
    description:
      'Root mountpoint of the snapshotted filesystem (for example a ZFS dataset mountpoint). Used by vfs_shadow_copy2 to locate the snapshot directory relative to the share.',
    paragraphs: [
      'With shadow:mountpoint, you can explicitly specify the mountpoint of the filesystem that holds the snapshots. This is recommended for ZFS datasets and when the share path points to a subdirectory inside the dataset.',
      'For ZFS shares exported directly from the dataset root, shadow:mountpoint and shadow:basedir typically match the share path (for example /mnt/kls-filestore).',
    ],
    synonymOf: null,
    deprecated: false,
    valueType: 'string',
  },
  {
    name: 'shadow:snapdir',
    normalizedName: 'shadow:snapdir',
    scope: 'S',
    anchorId: 'SHADOW_SNAPDIR',
    url: `${VFS_SHADOW_COPY2_URL}#id2`,
    defaultValue: '.snapshots',
    examples: ['shadow:snapdir = .zfs/snapshot', 'shadow:snapdir = .snapshots'],
    description:
      'Path to the directory containing filesystem snapshots, either relative to shadow:mountpoint or absolute. For ZFS, set this to .zfs/snapshot.',
    paragraphs: [
      'Path to the directory where snapshots are stored. When specified as a relative path, vfs_shadow_copy2 resolves it relative to shadow:mountpoint (or the share path).',
      'On OpenZFS datasets, snapshots are exposed under .zfs/snapshot.',
    ],
    synonymOf: null,
    deprecated: false,
    valueType: 'string',
  },
  {
    name: 'shadow:basedir',
    normalizedName: 'shadow:basedir',
    scope: 'S',
    anchorId: 'SHADOW_BASEDIR',
    url: `${VFS_SHADOW_COPY2_URL}#id2`,
    defaultValue: 'No default',
    examples: ['shadow:basedir = /mnt/kls-filestore'],
    description:
      'Directory where the snapshotted tree is rooted. Defaults to the share path; set explicitly to match the dataset mountpoint when using shadow:mountpoint.',
    paragraphs: [
      'Path from which snapshots are taken. When the share path is a subdirectory of a snapshotted dataset, set shadow:basedir to the dataset root (or share root if the share itself is the dataset).',
    ],
    synonymOf: null,
    deprecated: false,
    valueType: 'string',
  },
  {
    name: 'shadow:format',
    normalizedName: 'shadow:format',
    scope: 'S',
    anchorId: 'SHADOW_FORMAT',
    url: `${VFS_SHADOW_COPY2_URL}#id2`,
    defaultValue: '@GMT-%Y.%m.%d-%H.%M.%S',
    examples: [
      'shadow:format = backup_%Y-%m-%d_%H.%M.%S',
      'shadow:format = autosnap_%Y-%m-%d_%H:%M:%S_hourly',
      'shadow:format = @GMT-%Y.%m.%d-%H.%M.%S',
    ],
    description:
      'strftime(3) format used by vfs_shadow_copy2 to parse snapshot directory names into Windows Previous Versions timestamps.',
    paragraphs: [
      'Specifies the timestamp format of snapshot directory names using strftime(3) specifiers (such as %Y, %m, %d, %H, %M, %S).',
      'Snapshot names that do not match this format are ignored by Windows Previous Versions.',
    ],
    synonymOf: null,
    deprecated: false,
    valueType: 'string',
  },
  {
    name: 'shadow:sort',
    normalizedName: 'shadow:sort',
    scope: 'S',
    anchorId: 'SHADOW_SORT',
    url: `${VFS_SHADOW_COPY2_URL}#id2`,
    defaultValue: 'desc',
    examples: ['shadow:sort = desc', 'shadow:sort = asc'],
    description:
      'Sort order for snapshots returned to Windows Previous Versions ("desc" shows newest snapshots first; "asc" shows oldest first).',
    paragraphs: [
      'Determines the order in which vfs_shadow_copy2 presents snapshots to SMB clients. Use "desc" so Windows displays the most recent restore points at the top of the Previous Versions list.',
    ],
    synonymOf: null,
    deprecated: false,
    valueType: 'enum',
    enumValues: ['desc', 'asc'],
  },
  {
    name: 'shadow:localtime',
    normalizedName: 'shadow:localtime',
    scope: 'S',
    anchorId: 'SHADOW_LOCALTIME',
    url: `${VFS_SHADOW_COPY2_URL}#id2`,
    defaultValue: 'no',
    examples: ['shadow:localtime = yes', 'shadow:localtime = no'],
    description:
      'Interpret snapshot timestamp names using the server local timezone ("yes") instead of UTC ("no").',
    paragraphs: [
      'Set to "yes" if your snapshot naming script formats timestamps in the server local timezone. Leave as "no" if snapshot names are generated in UTC.',
    ],
    synonymOf: null,
    deprecated: false,
    valueType: 'boolean',
    enumValues: ['yes', 'no'],
  },
  {
    name: 'shadow:snapprefix',
    normalizedName: 'shadow:snapprefix',
    scope: 'S',
    anchorId: 'SHADOW_SNAPPREFIX',
    url: `${VFS_SHADOW_COPY2_URL}#id2`,
    defaultValue: 'No default',
    examples: ['shadow:snapprefix = ^autosnap_'],
    description:
      'Optional POSIX regular expression prefix matching snapshot names before the timestamp format (useful with sanoid/syncoid or multi-policy snapshot tools).',
    paragraphs: [
      'Allows matching snapshot names that include a variable prefix before shadow:delimiter and shadow:format.',
    ],
    synonymOf: null,
    deprecated: false,
    valueType: 'string',
  },
  {
    name: 'shadow:delimiter',
    normalizedName: 'shadow:delimiter',
    scope: 'S',
    anchorId: 'SHADOW_DELIMITER',
    url: `${VFS_SHADOW_COPY2_URL}#id2`,
    defaultValue: '_GMT-',
    examples: ['shadow:delimiter = _20'],
    description:
      'Delimiter string separating shadow:snapprefix from the timestamp portion matched by shadow:format.',
    paragraphs: [
      'Used together with shadow:snapprefix when snapshot names have variable prefixes before the timestamp.',
    ],
    synonymOf: null,
    deprecated: false,
    valueType: 'string',
  },
];

export const VFS_OPTION_DOC_MAP = new Map<string, SmbConfOptionDoc>(
  VFS_OPTION_DOCS.map((d) => [d.normalizedName, d])
);

export const MANAGED_SHARE_EXTRA_KEYS = new Set<string>([
  'hide unreadable',
  'shadow:mountpoint',
  'shadow:snapdir',
  'shadow:basedir',
  'shadow:format',
  'shadow:sort',
  'shadow:localtime',
]);

export function buildZfsShadowCopyDefaults(sharePath: string): Array<{ key: string; value: string }> {
  const cleanPath = (sharePath || '').trim() || '/mnt/storage';
  return [
    { key: 'shadow:mountpoint', value: cleanPath },
    { key: 'shadow:snapdir', value: '.zfs/snapshot' },
    { key: 'shadow:basedir', value: cleanPath },
    { key: 'shadow:format', value: 'backup_%Y-%m-%d_%H.%M.%S' },
    { key: 'shadow:sort', value: 'desc' },
    { key: 'shadow:localtime', value: 'yes' },
  ];
}

export function getExtraOptionValue(
  extras: Array<{ key: string; value: string }>,
  key: string
): string {
  const target = key.trim().toLowerCase();
  const match = extras.find((e) => e.key.trim().toLowerCase() === target);
  return match ? match.value : '';
}

export function setExtraOptionValue(
  extras: Array<{ key: string; value: string }>,
  key: string,
  value: string
): Array<{ key: string; value: string }> {
  const target = key.trim().toLowerCase();
  const trimmed = value.trim();
  const filtered = extras.filter((e) => e.key.trim().toLowerCase() !== target);
  if (!trimmed) return filtered;
  return [...filtered, { key: target, value: trimmed }];
}
