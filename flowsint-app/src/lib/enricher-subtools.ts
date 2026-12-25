export type SubToolCost = 'free' | 'credit' | 'paid' | 'slow'

export interface SubToolDef {
  id: string
  label: string
  cost: SubToolCost
  defaultEnabled: boolean
}

export interface EnricherSubToolConfig {
  mode: 'skip_steps' | 'sources'
  tools: SubToolDef[]
}

const STORAGE_KEY = 'flowsint:subtool-prefs:v2'

export const ENRICHER_SUBTOOLS: Record<string, EnricherSubToolConfig> = {
  machine_domain_recon: {
    mode: 'skip_steps',
    tools: [
      { id: 'domain_to_dns_records_doh', label: 'DNS Records (DoH)', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_ip', label: 'Resolve IP Addresses', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_email_security', label: 'Email Security (SPF/DMARC/CAA)', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_mail_posture', label: 'Mail Posture (DKIM/SRV/MTA-STS)', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_technologies_dns', label: 'DNS SaaS/Tech Fingerprint', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_subdomains_passive', label: 'Passive Subdomains (Top 80)', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_takeover_candidates', label: 'Subdomain Takeover Check', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_whois_rdap', label: 'RDAP WHOIS & Transfer Lock', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_website', label: 'Website Probe & Headers/TLS', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_tld_variants', label: 'Lookalike TLD Domains', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_breaches_xposedornot', label: 'XposedOrNot Domain Breaches', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_urlscan_scans', label: 'urlscan.io Scans', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_urlscan_ips', label: 'urlscan.io IPs', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_urlscan_technologies', label: 'urlscan.io Technologies', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_blacklist_abusebox', label: 'AbuseBox DNSBL Check', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_wayback_urls', label: 'Wayback Archived URLs', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_emails_pgp', label: 'PGP Keyserver Emails', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_github_code', label: 'GitHub Code Mentions', cost: 'credit', defaultEnabled: false },
      { id: 'ip_to_ports_shodan', label: 'Shodan IP Ports & Banners', cost: 'credit', defaultEnabled: false },
      { id: 'domain_to_otx', label: 'AlienVault OTX Threat Intel', cost: 'slow', defaultEnabled: false }
    ]
  },
  machine_website_recon: {
    mode: 'skip_steps',
    tools: [
      { id: 'website_to_domain', label: 'Pivot to Root Domain Recon', cost: 'free', defaultEnabled: true },
      { id: 'website_to_security_headers', label: 'HTTP Security Headers', cost: 'free', defaultEnabled: true },
      { id: 'website_to_tls_sslscan', label: 'TLS / SSL Certificate Audit', cost: 'free', defaultEnabled: true },
      { id: 'website_to_technologies_whatweb', label: 'WhatWeb Tech Stack', cost: 'free', defaultEnabled: true },
      { id: 'website_to_emails', label: 'Extract Page Emails', cost: 'free', defaultEnabled: true },
      { id: 'website_to_wallets', label: 'Extract Page Crypto Wallets', cost: 'free', defaultEnabled: true },
      { id: 'domain_to_github_code', label: 'GitHub Code Mentions', cost: 'credit', defaultEnabled: false },
      { id: 'ip_to_ports_shodan', label: 'Shodan IP Ports', cost: 'credit', defaultEnabled: false },
      { id: 'domain_to_otx', label: 'AlienVault OTX', cost: 'slow', defaultEnabled: false }
    ]
  },
  machine_ip_recon: {
    mode: 'skip_steps',
    tools: [
      { id: 'ip_to_ports_internetdb', label: 'Shodan InternetDB Ports', cost: 'free', defaultEnabled: true },
      { id: 'ip_to_vulns_internetdb', label: 'Shodan InternetDB CVEs', cost: 'free', defaultEnabled: true },
      { id: 'ip_to_technologies_internetdb', label: 'Shodan InternetDB Tech', cost: 'free', defaultEnabled: true },
      { id: 'ip_to_hostnames_internetdb', label: 'Shodan InternetDB Hostnames', cost: 'free', defaultEnabled: true },
      { id: 'ip_to_asn_ripestat', label: 'RIPEstat ASN & Prefixes', cost: 'free', defaultEnabled: true },
      { id: 'ip_to_organization_rdap', label: 'RDAP Network Org', cost: 'free', defaultEnabled: true },
      { id: 'ip_to_geo_ipwhois', label: 'ipwho.is Geolocation', cost: 'free', defaultEnabled: true },
      { id: 'ip_to_blacklist_abusebox', label: 'AbuseBox DNSBL', cost: 'free', defaultEnabled: true },
      { id: 'ip_to_greynoise', label: 'GreyNoise Community', cost: 'free', defaultEnabled: true },
      { id: 'ip_to_ports_shodan', label: 'Shodan Paid API Ports', cost: 'credit', defaultEnabled: false },
      { id: 'ip_to_otx', label: 'AlienVault OTX', cost: 'slow', defaultEnabled: false }
    ]
  },
  machine_email_recon: {
    mode: 'skip_steps',
    tools: [
      { id: 'email_to_domain', label: 'Extract Email Domain', cost: 'free', defaultEnabled: true },
      { id: 'email_to_gravatar', label: 'Gravatar Profile', cost: 'free', defaultEnabled: true },
      { id: 'email_to_pgp_identities', label: 'PGP Keyserver Identities', cost: 'free', defaultEnabled: true },
      { id: 'email_to_github_accounts', label: 'GitHub Account Lookup', cost: 'credit', defaultEnabled: false },
      { id: 'email_to_device_hudsonrock', label: 'Hudson Rock Infostealer', cost: 'free', defaultEnabled: true }
    ]
  },
  machine_username_recon: {
    mode: 'skip_steps',
    tools: [
      { id: 'username_to_profiles_public', label: 'Public Profiles Lookup', cost: 'free', defaultEnabled: true },
      { id: 'username_to_github_deep', label: 'GitHub Deep Profile', cost: 'credit', defaultEnabled: false },
      { id: 'username_to_device_hudsonrock', label: 'Hudson Rock Infostealer', cost: 'free', defaultEnabled: true }
    ]
  },
  domain_to_subdomains_passive: {
    mode: 'sources',
    tools: [
      { id: 'certspotter', label: 'CertSpotter CT Logs', cost: 'free', defaultEnabled: true },
      { id: 'hackertarget', label: 'HackerTarget Hostsearch', cost: 'free', defaultEnabled: true },
      { id: 'urlscan', label: 'urlscan.io Search', cost: 'free', defaultEnabled: true },
      { id: 'subdomain.center', label: 'subdomain.center', cost: 'free', defaultEnabled: true },
      { id: 'rapiddns', label: 'RapidDNS', cost: 'free', defaultEnabled: true },
      { id: 'shodan', label: 'Shodan DNS Subdomains', cost: 'credit', defaultEnabled: false }
    ]
  }
}

export function getSubToolConfig(enricherName: string): EnricherSubToolConfig | null {
  return ENRICHER_SUBTOOLS[enricherName] ?? null
}

function readAllPrefs(): Record<string, string[]> {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return {}
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

export function getEnabledSubTools(enricherName: string): string[] {
  const cfg = getSubToolConfig(enricherName)
  if (!cfg) return []
  const prefs = readAllPrefs()
  if (Array.isArray(prefs[enricherName])) {
    const valid = new Set(cfg.tools.map((t) => t.id))
    return prefs[enricherName].filter((id) => valid.has(id))
  }
  return cfg.tools.filter((t) => t.defaultEnabled).map((t) => t.id)
}

export function saveEnabledSubTools(enricherName: string, enabledIds: string[]): void {
  try {
    const prefs = readAllPrefs()
    prefs[enricherName] = enabledIds
    localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs))
  } catch {
    // ignore storage quota errors
  }
}

export function buildSubToolParams(enricherName: string): Record<string, string> {
  const cfg = getSubToolConfig(enricherName)
  if (!cfg) return {}
  const enabled = new Set(getEnabledSubTools(enricherName))
  if (cfg.mode === 'sources') {
    if (enabled.size === cfg.tools.length) return {}
    return { sources: Array.from(enabled).join(',') }
  }
  const skipped = cfg.tools.filter((t) => !enabled.has(t.id)).map((t) => t.id)
  if (skipped.length === 0) return {}
  return { skip_steps: skipped.join(',') }
}
