export interface QuickReconTarget {
  nodeType: 'domain' | 'website' | 'ip' | 'email' | 'username'
  label: string
  properties: Record<string, string>
  machine: string
}

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/
const IPV6_RE = /^[0-9a-f:]+:[0-9a-f:]+$/i
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/
const URL_RE = /^https?:\/\/.+/i
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i

export function detectQuickTarget(raw: string): QuickReconTarget | null {
  const s = raw.trim()
  if (!s || /\s/.test(s)) return null

  if (EMAIL_RE.test(s)) {
    const email = s.toLowerCase()
    return {
      nodeType: 'email',
      label: email,
      properties: { email },
      machine: 'machine_email_recon'
    }
  }

  if (URL_RE.test(s)) {
    return {
      nodeType: 'website',
      label: s,
      properties: { url: s },
      machine: 'machine_website_recon'
    }
  }

  if (IPV4_RE.test(s) || (s.includes(':') && IPV6_RE.test(s))) {
    return {
      nodeType: 'ip',
      label: s,
      properties: { address: s },
      machine: 'machine_ip_recon'
    }
  }

  const stripped = s.replace(/\/+$/, '')
  if (DOMAIN_RE.test(stripped)) {
    const domain = stripped.toLowerCase()
    return {
      nodeType: 'domain',
      label: domain,
      properties: { domain },
      machine: 'machine_domain_recon'
    }
  }

  return {
    nodeType: 'username',
    label: s,
    properties: { value: s },
    machine: 'machine_username_recon'
  }
}

const MACHINE_BY_TYPE: Record<string, string> = {
  domain: 'machine_domain_recon',
  website: 'machine_website_recon',
  ip: 'machine_ip_recon',
  email: 'machine_email_recon',
  username: 'machine_username_recon',
  organization: 'organization_to_domains_crtsh_org',
  asn: 'asn_to_prefixes_ripestat',
  technology: 'technology_to_cves_hexbrain',
  cve: 'cve_to_epss_kev',
  finding: 'entities_in_properties',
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
