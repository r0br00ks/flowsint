import type * as LucideIcons from 'lucide-react'
import type { GraphEdge, GraphNode } from '@/types'

export interface NodeVisualSpec {
  /** Normalized canonical key (e.g. 'switch_router', 'dns', 'cve', 'default') */
  key: string
  /** Lucide icon component name */
  icon: keyof typeof LucideIcons
  /** Primary badge color (hex) */
  color: string
  /** Short display label for type badges & group cards */
  label: string
  /** Optional tiny corner badge text (e.g. 'DNS', 'NS', 'IP', 'WWW', 'AS') */
  badge?: string
}

const FALLBACK_SPEC: NodeVisualSpec = {
  key: 'default',
  icon: 'Box',
  color: '#64748b',
  label: 'Entity'
}

/**
 * Complete Maltego-style icon-first mapping for every Flowsint entity type
 * and backend `finding_type` / `device_type` value (see KNOWLEDGE-Maltego-Reference.md
 * and deploy/overlay/enrichers/exposure_helpers.py).
 */
export const MALTEGO_TYPE_SPECS: Record<string, NodeVisualSpec> = {
  // Infrastructure & DNS
  domain: { key: 'domain', icon: 'Globe', color: '#3b82f6', label: 'Domain', badge: 'DOM' },
  dns: { key: 'dns', icon: 'Server', color: '#f97316', label: 'DNS', badge: 'DNS' },
  dnsrecord: { key: 'dns', icon: 'Server', color: '#f97316', label: 'DNS Record', badge: 'DNS' },
  ns: { key: 'ns', icon: 'HardDrive', color: '#b91c1c', label: 'Nameserver', badge: 'NS' },
  website: { key: 'website', icon: 'Monitor', color: '#22c55e', label: 'Website', badge: 'WWW' },
  ip: { key: 'ip', icon: 'Cpu', color: '#f59e0b', label: 'IP', badge: 'IP' },
  cidr: { key: 'cidr', icon: 'Grid3x3', color: '#14b8a6', label: 'CIDR', badge: 'NET' },
  asn: { key: 'asn', icon: 'Snowflake', color: '#2563eb', label: 'ASN', badge: 'AS' },
  open_port: { key: 'open_port', icon: 'Plug', color: '#d97706', label: 'Open Port', badge: 'PRT' },
  openport: { key: 'open_port', icon: 'Plug', color: '#d97706', label: 'Open Port', badge: 'PRT' },
  port: { key: 'open_port', icon: 'Plug', color: '#d97706', label: 'Port', badge: 'PRT' },

  // Devices & Exposed Assets (from Shodan / ZoomEye `classify_device`)
  database: { key: 'database', icon: 'Database', color: '#8b5cf6', label: 'Database', badge: 'DB' },
  document: { key: 'document', icon: 'FileText', color: '#64748b', label: 'Document', badge: 'DOC' },
  switch_router: {
    key: 'switch_router',
    icon: 'Router',
    color: '#0ea5e9',
    label: 'Switch / Router',
    badge: 'NET'
  },
  iot_camera: {
    key: 'iot_camera',
    icon: 'Camera',
    color: '#ec4899',
    label: 'IoT Camera',
    badge: 'CAM'
  },
  web_server: {
    key: 'web_server',
    icon: 'ServerCog',
    color: '#10b981',
    label: 'Web Server',
    badge: 'WEB'
  },
  exposed_host: {
    key: 'exposed_host',
    icon: 'ShieldAlert',
    color: '#ea580c',
    label: 'Exposed Host',
    badge: 'EXP'
  },
  vulnerable_host: {
    key: 'vulnerable_host',
    icon: 'ShieldAlert',
    color: '#dc2626',
    label: 'Vulnerable Host',
    badge: 'VUL'
  },

  // Locations & Organizations
  location: { key: 'location', icon: 'MapPin', color: '#ef4444', label: 'Location', badge: 'LOC' },
  organization: {
    key: 'organization',
    icon: 'Building2',
    color: '#6366f1',
    label: 'Organization',
    badge: 'ORG'
  },
  org: {
    key: 'organization',
    icon: 'Building2',
    color: '#6366f1',
    label: 'Organization',
    badge: 'ORG'
  },
  legalentity: {
    key: 'organization',
    icon: 'Building2',
    color: '#6366f1',
    label: 'Organization',
    badge: 'ORG'
  },

  // People, Identity & Social
  email: { key: 'email', icon: 'AtSign', color: '#0d9488', label: 'Email', badge: '@' },
  phone: { key: 'phone', icon: 'Phone', color: '#16a34a', label: 'Phone', badge: 'TEL' },
  person: { key: 'person', icon: 'User', color: '#3b82f6', label: 'Person', badge: 'PER' },
  individual: { key: 'person', icon: 'User', color: '#3b82f6', label: 'Person', badge: 'PER' },
  social: { key: 'social', icon: 'Share2', color: '#a855f7', label: 'Social', badge: 'SOC' },
  socialaccount: { key: 'social', icon: 'Share2', color: '#a855f7', label: 'Social', badge: 'SOC' },
  username: { key: 'person', icon: 'UserCheck', color: '#8b5cf6', label: 'Username', badge: 'USR' },

  // Crypto
  wallet: { key: 'wallet', icon: 'Wallet', color: '#eab308', label: 'Wallet', badge: 'BTC' },
  cryptowallet: { key: 'wallet', icon: 'Wallet', color: '#eab308', label: 'Wallet', badge: 'BTC' },

  // Threat Intel, Vulns & Findings
  breach: { key: 'breach', icon: 'ShieldOff', color: '#e11d48', label: 'Breach', badge: 'BRK' },
  technology: {
    key: 'technology',
    icon: 'Layers',
    color: '#06b6d4',
    label: 'Technology',
    badge: 'TEC'
  },
  cve: { key: 'cve', icon: 'Bug', color: '#f43f5e', label: 'CVE', badge: 'CVE' },
  exploit: { key: 'exploit', icon: 'Flame', color: '#dc2626', label: 'Exploit', badge: 'EXP' },
  finding: {
    key: 'finding',
    icon: 'AlertTriangle',
    color: '#ef4444',
    label: 'Finding',
    badge: 'FND'
  }
}

const normalizeTypeKey = (raw: unknown): string =>
  String(raw ?? '')
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')

/**
 * Determine the effective visual subtype for a node, checking backend
 * `finding_type` and `device_type` properties before falling back to `nodeType`.
 */
export const getEffectiveNodeTypeKey = (
  node: Pick<GraphNode, 'nodeType' | 'nodeProperties'>
): string => {
  const props = node.nodeProperties
  const findingType = normalizeTypeKey(props?.finding_type)
  if (findingType && MALTEGO_TYPE_SPECS[findingType]) return findingType

  const deviceType = normalizeTypeKey(props?.device_type)
  if (deviceType && MALTEGO_TYPE_SPECS[deviceType]) return deviceType

  const nodeType = normalizeTypeKey(node.nodeType)
  if (nodeType === 'dnsrecord') {
    const recType = normalizeTypeKey(props?.record_type ?? props?.type)
    if (recType === 'ns') return 'ns'
  }
  if (nodeType) return nodeType
  return 'default'
}

export const resolveNodeVisualSpec = (
  node: Pick<GraphNode, 'nodeType' | 'nodeProperties'>
): NodeVisualSpec => {
  const effectiveKey = getEffectiveNodeTypeKey(node)
  if (MALTEGO_TYPE_SPECS[effectiveKey]) {
    return MALTEGO_TYPE_SPECS[effectiveKey]
  }
  const fallbackLabel = String(node.nodeType || '').trim()
  return {
    ...FALLBACK_SPEC,
    key: effectiveKey || 'default',
    label: fallbackLabel ? formatTypeLabel(fallbackLabel) : FALLBACK_SPEC.label
  }
}

export const resolveTypeIconName = (typeKey: string): keyof typeof LucideIcons => {
  const normalized = normalizeTypeKey(typeKey)
  return MALTEGO_TYPE_SPECS[normalized]?.icon ?? FALLBACK_SPEC.icon
}

export const formatTypeLabel = (rawType: string): string => {
  const normalized = normalizeTypeKey(rawType)
  if (MALTEGO_TYPE_SPECS[normalized]) return MALTEGO_TYPE_SPECS[normalized].label
  if (!normalized) return 'Entity'
  return normalized
    .split('_')
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ')
}

/**
 * Extract the cleanest human-readable relationship / transform label from an edge.
 * Checks standard `label`, `type`, `caption`, and any optional transform/source metadata.
 */
export const resolveEdgeLabel = (
  edge: Pick<GraphEdge, 'label' | 'type' | 'caption'> & Record<string, unknown>
): string => {
  const candidates = [
    edge.label,
    edge.source_transform,
    edge.transform,
    edge.enricher,
    edge.caption,
    edge.type
  ]
  for (const raw of candidates) {
    if (typeof raw === 'string') {
      const cleaned = raw.trim()
      if (cleaned) return cleaned
    }
  }
  return ''
}

/** Check whether a GraphNode is a synthetic collapsible group card */
export const isGroupCardNode = (node: Pick<GraphNode, 'nodeProperties'>): boolean =>
  Boolean(node.nodeProperties?.__isGroupCard)

export interface GroupCardMetadata {
  groupKey: string
  parentId: string
  childType: string
  count: number
  previewItems: string[]
  memberIds: string[]
}

export const getGroupCardMetadata = (
  node: Pick<GraphNode, 'nodeProperties'>
): GroupCardMetadata | null => {
  const props = node.nodeProperties
  if (!props?.__isGroupCard) return null
  return {
    groupKey: String(props.groupKey || ''),
    parentId: String(props.parentId || ''),
    childType: String(props.childType || 'default'),
    count: Number(props.count || 0),
    previewItems: Array.isArray(props.previewItems)
      ? props.previewItems.map((x) => String(x))
      : [],
    memberIds: Array.isArray(props.memberIds) ? props.memberIds.map((x) => String(x)) : []
  }
}
