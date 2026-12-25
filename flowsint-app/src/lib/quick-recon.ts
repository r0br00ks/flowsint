export type QuickTargetType =
  | 'domain'
  | 'website'
  | 'image'
  | 'ip'
  | 'email'
  | 'username'
  | 'organization'
  | 'individual'
  | 'cryptowallet'
  | 'cve'
  | 'asn'
  | 'phone'

export type QuickTargetFilter = 'auto' | QuickTargetType

export interface QuickReconTarget {
  nodeType: QuickTargetType
  label: string
  properties: Record<string, string | number>
  machine: string
  depth: '2'
}

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/
const IPV6_RE = /^[0-9a-f:]+:[0-9a-f:]+$/i
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/
const URL_RE = /^https?:\/\/\S+$/i
const IMAGE_URL_RE = /^https?:\/\/\S+\.(?:jpe?g|png|webp|gif|bmp|tiff?)(?:\?\S*)?$/i
const DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i
const CVE_RE = /^CVE-\d{4}-\d{4,7}$/i
const ASN_RE = /^AS(\d{1,10})$/i
const BTC_BECH32_RE = /^(?:bc1|tb1)[a-z0-9]{25,87}$/i
const BTC_BASE58_RE = /^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/
const ETH_WALLET_RE = /^0x[a-fA-F0-9]{40}$/
const PHONE_RE = /^\+?[0-9][0-9\s().-]{6,18}[0-9]$/

function buildTarget(type: QuickTargetType, raw: string): QuickReconTarget {
  const s = raw.trim()
  // Quick Recon bar ALWAYS stops at 2 layers (fast Free discovery). Deep pivoting happens when you click a node.
  switch (type) {
    case 'email': {
      const email = s.toLowerCase()
      return { nodeType: 'email', label: email, properties: { email }, machine: 'machine_run_all_email', depth: '2' }
    }
    case 'image':
      return { nodeType: 'image', label: s, properties: { url: s }, machine: 'machine_run_all_image', depth: '2' }
    case 'website':
      return { nodeType: 'website', label: s, properties: { url: s }, machine: 'machine_run_all_website', depth: '2' }
    case 'ip':
      return { nodeType: 'ip', label: s, properties: { address: s }, machine: 'machine_run_all_ip', depth: '2' }
    case 'domain': {
      const domain = s.replace(/\/+$/, '').toLowerCase()
      return { nodeType: 'domain', label: domain, properties: { domain }, machine: 'machine_run_all_domain', depth: '2' }
    }
    case 'cryptowallet':
      return {
        nodeType: 'cryptowallet',
        label: s,
        properties: { address: s },
        machine: 'machine_run_all_cryptowallet',
        depth: '2'
      }
    case 'cve': {
      const cve = s.toUpperCase()
      return { nodeType: 'cve', label: cve, properties: { cve_id: cve }, machine: 'machine_run_all_cve', depth: '2' }
    }
    case 'asn': {
      const m = ASN_RE.exec(s)
      const num = m ? parseInt(m[1], 10) : parseInt(s.replace(/\D/g, ''), 10) || 0
      const label = `AS${num}`
      return {
        nodeType: 'asn',
        label,
        properties: { number: num, asn_str: label },
        machine: 'machine_run_all_asn',
        depth: '2'
      }
    }
    case 'phone':
      return { nodeType: 'phone', label: s, properties: { number: s }, machine: 'machine_run_all_phone', depth: '2' }
    case 'username': {
      const val = s.replace(/^@+/, '')
      return {
        nodeType: 'username',
        label: val,
        properties: { value: val },
        machine: 'machine_run_all_username',
        depth: '2'
      }
    }
    case 'individual': {
      const parts = s.split(/\s+/)
      return {
        nodeType: 'individual',
        label: s,
        properties: {
          full_name: s,
          first_name: parts[0] || s,
          last_name: parts.slice(1).join(' ')
        },
        machine: 'machine_run_all_individual',
        depth: '2'
      }
    }
    case 'organization':
    default:
      return {
        nodeType: 'organization',
        label: s,
        properties: { name: s },
        machine: 'machine_run_all_organization',
        depth: '2'
      }
  }
}

export function detectQuickTarget(
  raw: string,
  filter: QuickTargetFilter = 'auto'
): QuickReconTarget | null {
  const s = raw.trim()
  if (!s) return null

  if (filter !== 'auto') {
    return buildTarget(filter, s)
  }

  if (EMAIL_RE.test(s)) return buildTarget('email', s)
  if (IMAGE_URL_RE.test(s)) return buildTarget('image', s)
  if (URL_RE.test(s)) return buildTarget('website', s)
  if (IPV4_RE.test(s) || (s.includes(':') && !/\s/.test(s) && IPV6_RE.test(s))) {
    return buildTarget('ip', s)
  }
  if (BTC_BECH32_RE.test(s) || BTC_BASE58_RE.test(s) || ETH_WALLET_RE.test(s)) {
    return buildTarget('cryptowallet', s)
  }
  if (CVE_RE.test(s)) return buildTarget('cve', s)
  if (ASN_RE.test(s)) return buildTarget('asn', s)
  if (PHONE_RE.test(s) && s.replace(/\D/g, '').length >= 7) {
    return buildTarget('phone', s)
  }

  const stripped = s.replace(/\/+$/, '')
  if (!/\s/.test(stripped) && DOMAIN_RE.test(stripped)) {
    return buildTarget('domain', stripped)
  }
  if (s.startsWith('@') && !/\s/.test(s) && s.length > 1) {
    return buildTarget('username', s)
  }

  // Broad discovery term (e.g. "Techbrooks", "Trupanion Inc") -> 2-layer Organization discovery
  return buildTarget('organization', s)
}

const MACHINE_BY_TYPE: Record<string, string> = {
  domain: 'machine_run_all_domain',
  website: 'machine_run_all_website',
  image: 'machine_run_all_image',
  ip: 'machine_run_all_ip',
  email: 'machine_run_all_email',
  username: 'machine_run_all_username',
  organization: 'machine_run_all_organization',
  individual: 'machine_run_all_individual',
  cryptowallet: 'machine_run_all_cryptowallet',
  asn: 'machine_run_all_asn',
  cve: 'machine_run_all_cve',
  phone: 'machine_run_all_phone',
  finding: 'machine_run_all_finding',
  technology: 'technology_to_cves_hexbrain',
  whois: 'entities_in_properties',
  dnsrecord: 'entities_in_properties',
  openport: 'entities_in_properties',
  breach: 'entities_in_properties',
  socialaccount: 'entities_in_properties'
}

export function getMachineForNodeType(nodeType: string | null | undefined): string | null {
  if (!nodeType) return null
  return MACHINE_BY_TYPE[nodeType.toLowerCase()] ?? null
}
