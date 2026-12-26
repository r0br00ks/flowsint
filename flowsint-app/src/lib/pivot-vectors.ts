import type { Enricher } from '@/types'

export type EntityFamily = 'infra' | 'finding' | 'identity' | 'corporate' | 'crypto' | 'media'

export interface VectorDefinition {
  id: string
  code?: string
  label: string
  description: string
  defaultExpanded?: boolean
}

export interface VectorGroup {
  vector: VectorDefinition
  enrichers: Enricher[]
}

const INFRA_TYPES = new Set([
  'domain',
  'ip',
  'asn',
  'cidr',
  'website',
  'openport',
  'port',
  'technology',
  'cve',
  'dnsrecord',
  'whois'
])

const IDENTITY_TYPES = new Set([
  'individual',
  'username',
  'email',
  'phone',
  'socialaccount',
  'breach'
])

const CORPORATE_TYPES = new Set(['organization', 'legalentity'])

const CRYPTO_TYPES = new Set([
  'cryptowallet',
  'cryptowallettransaction',
  'bankaccount',
  'cryptonft'
])

const MEDIA_TYPES = new Set(['image', 'document', 'file'])

export function getEntityFamily(nodeType: string | null | undefined): EntityFamily {
  const t = (nodeType || '').toLowerCase()
  if (t === 'finding') return 'finding'
  if (MEDIA_TYPES.has(t)) return 'media'
  if (IDENTITY_TYPES.has(t)) return 'identity'
  if (CORPORATE_TYPES.has(t)) return 'corporate'
  if (CRYPTO_TYPES.has(t)) return 'crypto'
  if (INFRA_TYPES.has(t)) return 'infra'
  return 'infra'
}

export const FAMILY_LABELS: Record<EntityFamily, string> = {
  infra: 'MITRE ATT&CK Tactics',
  finding: 'Finding Pivot Vectors',
  identity: 'Identity OSINT (TA0043.004)',
  corporate: 'Corporate Intel (TA0043.007)',
  crypto: 'Financial & On-Chain (TA0042)',
  media: 'Visual / Media OSINT'
}

export const VECTORS_BY_FAMILY: Record<EntityFamily, VectorDefinition[]> = {
  infra: [
    {
      id: 'machines',
      code: 'AUTO',
      label: '1-Click Recon Chains',
      description: 'Automated multi-step passive machines for this entity.',
      defaultExpanded: true
    },
    {
      id: 'TA0043',
      code: 'TA0043',
      label: 'Reconnaissance',
      description: 'Passive DNS, subdomains, WHOIS, certs, tech stack, web archive & code mentions.',
      defaultExpanded: true
    },
    {
      id: 'TA0042',
      code: 'TA0042',
      label: 'Resource Development',
      description: 'Lookalike domains, ASN peers/prefixes, CIDR ranges & neighboring infrastructure.'
    },
    {
      id: 'TA0006',
      code: 'TA0006',
      label: 'Credential Access',
      description: 'Infostealer logs, breach databases, exposed credentials & PGP identities.'
    },
    {
      id: 'TA0001',
      code: 'TA0001',
      label: 'Initial Access & Exposure',
      description: 'Subdomain takeover, CVEs/EPSS/KEV, TLS/headers, mail posture, open ports & active scanners.'
    },
    {
      id: 'TA0011',
      code: 'TA0011',
      label: 'C2 & Threat Intel',
      description: 'Malware feeds, OTX, URLhaus, blocklists & reputation intelligence.'
    },
    {
      id: 'triage',
      code: 'OPS',
      label: 'Triage, Extraction & Reporting',
      description: 'Entity extraction from properties, DefectDojo estate lookup & external workflows.'
    }
  ],
  finding: [
    {
      id: 'finding_extract',
      code: 'PIVOT',
      label: 'Extract & Spawn Entities',
      description: 'Pull domains, lookalikes, CVEs, IPs, URLs, emails & wallets out of this finding.',
      defaultExpanded: true
    },
    {
      id: 'finding_verify',
      code: 'TA0001',
      label: 'Verify / Active Test',
      description: 'Confirm live reachability, headers, redirects or takeover fingerprints.',
      defaultExpanded: true
    },
    {
      id: 'finding_context',
      code: 'TA0043',
      label: 'CVE & Threat Context',
      description: 'Enrich referenced CVEs with FIRST EPSS probability and CISA KEV status.',
      defaultExpanded: true
    },
    {
      id: 'finding_triage',
      code: 'OPS',
      label: 'AI Triage & Reporting',
      description: 'Generate MITRE mapping, verification commands, next pivots & remediation.',
      defaultExpanded: true
    },
    {
      id: 'finding_exploit',
      code: 'TA0002',
      label: 'Exploit & PoC Lookup',
      description: 'Search public PoCs, Nuclei templates & Exploit-DB references.'
    }
  ],
  identity: [
    {
      id: 'machines',
      code: 'AUTO',
      label: '1-Click Recon Chains',
      description: 'Automated multi-step identity recon machines.',
      defaultExpanded: true
    },
    {
      id: 'id_discovery',
      code: 'TA0043',
      label: 'Account & Profile Discovery',
      description: 'Username/email footprint across public sites, GitHub, Gravatar & social platforms.',
      defaultExpanded: true
    },
    {
      id: 'id_breach',
      code: 'TA0006',
      label: 'Breach & Stealer Exposure',
      description: 'Infostealer devices, breach history & credential leaks.'
    },
    {
      id: 'id_org',
      code: 'TA0043',
      label: 'Org & Infrastructure Ties',
      description: 'Linked organizations, owned domains & PGP key identities.'
    },
    {
      id: 'id_comms',
      code: 'OSINT',
      label: 'Contact & Comms',
      description: 'Carrier lookups, messaging accounts & email intelligence.'
    },
    {
      id: 'triage',
      code: 'OPS',
      label: 'Entity Extraction',
      description: 'Extract embedded entities from node properties.'
    }
  ],
  corporate: [
    {
      id: 'corp_registry',
      code: 'TA0043',
      label: 'Registry & Ownership',
      description: 'GLEIF Legal Entity Identifier (LEI), parent/subsidiary records & org info.',
      defaultExpanded: true
    },
    {
      id: 'corp_infra',
      code: 'TA0043',
      label: 'Digital Footprint & Infra',
      description: 'Org TLS certificates (crt.sh), domains & ASN infrastructure.',
      defaultExpanded: true
    },
    {
      id: 'corp_people',
      code: 'OSINT',
      label: 'People & Key Personnel',
      description: 'Executives, staff emails, GitHub org members & public bios.'
    },
    {
      id: 'corp_brand',
      code: 'TA0042',
      label: 'Brand & Abuse Surface',
      description: 'Lookalike domains, darkweb mentions, stealer exposure & brand impersonation.'
    },
    {
      id: 'triage',
      code: 'OPS',
      label: 'Entity Extraction',
      description: 'Extract embedded entities from node properties.'
    }
  ],
  crypto: [
    {
      id: 'crypto_flow',
      code: 'CHAIN',
      label: 'On-Chain Flow & Clustering',
      description: 'Transactions, UTXOs, balances, NFTs & counterparty address clusters.',
      defaultExpanded: true
    },
    {
      id: 'crypto_attr',
      code: 'INTEL',
      label: 'Attribution & Sanctions',
      description: 'Exchange/mixer labels, OFAC sanctions & scam/abuse databases.'
    },
    {
      id: 'crypto_osint',
      code: 'TA0043',
      label: 'Off-Chain OSINT Mentions',
      description: 'GitHub, paste sites, forums & web pages referencing this wallet.'
    },
    {
      id: 'triage',
      code: 'OPS',
      label: 'Entity Extraction',
      description: 'Extract embedded entities from node properties.'
    }
  ],
  media: [
    {
      id: 'machines',
      code: 'AUTO',
      label: '1-Click Free Discovery',
      description: 'Run all free passive visual/metadata enrichers on this image.',
      defaultExpanded: true
    },
    {
      id: 'media_forensics',
      code: 'EXIF',
      label: 'Metadata & Forensics (Free)',
      description: 'Extract EXIF camera/device info, capture timestamps, SHA-256 & GPS coordinates.',
      defaultExpanded: true
    },
    {
      id: 'media_geo',
      code: 'AI',
      label: 'AI Visual Geolocation (Paid / Gemini)',
      description: 'Gemini Vision + Search Grounding to geolocate landmarks, storefronts & street signs.',
      defaultExpanded: true
    },
    {
      id: 'media_reverse',
      code: 'OSINT',
      label: 'Reverse Image Sightings',
      description: 'Find public web pages & social profiles where this photo appears (Google Lens / TinEye).'
    },
    {
      id: 'media_colab',
      code: 'GPU',
      label: 'Colab GPU (Upscale / GeoCLIP)',
      description: 'Optional free Colab GPU worker for blurry sign upscaling & neural geolocalization.'
    },
    {
      id: 'triage',
      code: 'OPS',
      label: 'Entity Extraction',
      description: 'Extract embedded entities from image metadata/notes.'
    }
  ]
}

// Explicit vector assignment for all known enrichers (133 live enrichers).
const ENRICHER_TO_VECTOR: Record<string, string> = {
  // Machines
  machine_domain_recon: 'machines',
  machine_run_all_domain: 'machines',
  machine_ip_recon: 'machines',
  machine_run_all_ip: 'machines',
  machine_website_recon: 'machines',
  machine_run_all_website: 'machines',
  machine_email_recon: 'machines',
  machine_run_all_email: 'machines',
  machine_username_recon: 'machines',
  machine_run_all_username: 'machines',

  // Infra: TA0043 Reconnaissance
  domain_to_dns: 'TA0043',
  domain_to_dns_records_doh: 'TA0043',
  domain_to_ip: 'TA0043',
  domain_to_ips_spiderfoot: 'TA0043',
  domain_to_root_domain: 'TA0043',
  domain_to_subdomains: 'TA0043',
  domain_to_subdomains_common: 'TA0043',
  domain_to_subdomains_cvengine: 'TA0043',
  domain_to_subdomains_passive: 'TA0043',
  domain_to_subdomains_spiderfoot: 'TA0043',
  domain_to_technologies_dns: 'TA0043',
  domain_to_urlscan_ips: 'TA0043',
  domain_to_urlscan_scans: 'TA0043',
  domain_to_urlscan_technologies: 'TA0043',
  domain_to_wayback_urls: 'TA0043',
  domain_to_website: 'TA0043',
  domain_to_whois_rdap: 'TA0043',
  domain_to_github_code: 'TA0043',
  domain_to_emails_spiderfoot: 'TA0043',
  domain_to_wallets: 'TA0043',
  domain_to_dummy: 'TA0043',
  ip_to_domain: 'TA0043',
  ip_to_domains_spiderfoot: 'TA0043',
  ip_to_dummy_domains: 'TA0043',
  ip_to_geo_ipwhois: 'TA0043',
  ip_to_hostnames_internetdb: 'TA0043',
  ip_to_infos: 'TA0043',
  ip_to_intelligence: 'TA0043',
  ip_to_organization_rdap: 'TA0043',
  ip_to_technologies_internetdb: 'TA0043',
  tech_detect: 'TA0043',
  website_to_crawler: 'TA0043',
  website_to_domain: 'TA0043',
  website_to_emails: 'TA0043',
  website_to_entities_llm: 'TA0043',
  website_to_links: 'TA0043',
  website_to_phones: 'TA0043',
  website_to_technologies_whatweb: 'TA0043',
  website_to_text: 'TA0043',
  website_to_wallets: 'TA0043',
  website_to_webtrackers: 'TA0043',

  // Infra: TA0042 Resource Development
  domain_to_asn: 'TA0042',
  domain_to_history: 'TA0042',
  domain_to_kali_dnstwist: 'TA0042',
  domain_to_tld_variants: 'TA0042',
  domain_to_whois_history: 'TA0042',
  ip_to_asn: 'TA0042',
  ip_to_asn_ripestat: 'TA0042',
  asn_to_cidrs: 'TA0042',
  asn_to_peers_peeringdb: 'TA0042',
  asn_to_prefixes_ripestat: 'TA0042',
  cidr_to_ips: 'TA0042',

  // Infra: TA0006 Credential Access
  domain_to_breaches_xposedornot: 'TA0006',
  domain_to_dehashed: 'TA0006',
  domain_to_emails_pgp: 'TA0006',
  domain_to_infostealer_hudsonrock: 'TA0006',

  // Infra: TA0001 Initial Access & Exposure
  domain_to_cves_cvengine: 'TA0001',
  domain_to_email_security: 'TA0001',
  domain_to_findings_cvengine: 'TA0001',
  domain_to_findings_xalgorix: 'TA0001',
  domain_to_mail_posture: 'TA0001',
  domain_to_pentest_artex: 'TA0001',
  domain_to_scan_cvengine: 'TA0001',
  domain_to_takeover_candidates: 'TA0001',
  domain_to_tls: 'TA0001',
  ip_to_ports: 'TA0001',
  ip_to_ports_internetdb: 'TA0001',
  ip_to_ports_nmap: 'TA0001',
  ip_to_ports_shodan: 'TA0001',
  ip_to_vulns_internetdb: 'TA0001',
  website_to_kali_nuclei: 'TA0001',
  website_to_pentest_artex: 'TA0001',
  website_to_security_headers: 'TA0001',
  website_to_test_redwitness: 'TA0001',
  website_to_tls_sslscan: 'TA0001',
  website_to_waf_wafw00f: 'TA0001',
  cve_to_epss_kev: 'TA0001',
  technology_to_cves_hexbrain: 'TA0001',

  // Infra: TA0011 C2 & Threat Intel
  domain_to_blacklist_abusebox: 'TA0011',
  domain_to_findings_urlhaus: 'TA0011',
  domain_to_otx: 'TA0011',
  ip_to_blacklist_abusebox: 'TA0011',
  ip_to_findings_urlhaus: 'TA0011',
  ip_to_fraudscore: 'TA0011',
  ip_to_greynoise: 'TA0011',
  ip_to_otx: 'TA0011',
  website_to_findings_urlhaus: 'TA0011',

  // Infra / Generic: Triage & Reporting
  cve_to_findings_defectdojo: 'triage',
  technology_to_findings_defectdojo: 'triage',
  entities_in_properties: 'triage',
  entities_in_properties_llm: 'triage',
  n8n_connector: 'triage',

  // Findings
  finding_to_entities: 'finding_extract',
  finding_to_verify_http: 'finding_verify',
  finding_to_cve_context: 'finding_context',
  finding_to_kali_searchsploit: 'finding_exploit',
  finding_to_triage_llm: 'finding_triage',

  // Identity
  individual_to_web_presence: 'id_discovery',
  individual_to_verified_usernames: 'id_discovery',
  individual_to_email_candidates: 'id_discovery',
  username_to_github_deep: 'id_discovery',
  username_to_profiles_public: 'id_discovery',
  username_to_wmn_sites: 'id_discovery',
  username_to_socials_maigret: 'id_discovery',
  username_to_socials_sherlock: 'id_discovery',
  email_to_github_accounts: 'id_discovery',
  email_to_gravatar: 'id_discovery',
  email_to_holehe: 'id_discovery',
  email_to_username: 'id_discovery',
  email_to_breaches: 'id_breach',
  email_to_device_hudsonrock: 'id_breach',
  phone_to_device_hudsonrock: 'id_breach',
  username_to_dehashed: 'id_breach',
  username_to_device_hudsonrock: 'id_breach',
  individual_to_domains: 'id_org',
  individual_to_emails_pgp: 'id_org',
  individual_to_organization: 'id_org',
  email_to_domain: 'id_org',
  email_to_domains: 'id_org',
  email_to_pgp_identities: 'id_org',
  email_to_intelligence: 'id_comms',
  phone_to_carrier: 'id_comms',

  // Corporate
  organization_to_legal_entities_gleif: 'corp_registry',
  org_to_infos: 'corp_registry',
  organization_to_brand_domains: 'corp_infra',
  organization_to_domains_crtsh_org: 'corp_infra',
  org_to_domains: 'corp_infra',
  org_to_asn: 'corp_infra',

  // Crypto
  cryptowallet_to_bitcoin_transactions: 'crypto_flow',
  cryptowallet_to_transactions: 'crypto_flow',
  cryptowallet_to_nfts: 'crypto_flow',

  // Visual / Media OSINT
  machine_run_all_image: 'machines',
  image_to_exif: 'media_forensics',
  image_to_geolocate_gemini: 'media_geo',
  image_to_reverse_search: 'media_reverse'
}

export function isActiveEnricher(enricher: Enricher): boolean {
  const schema = enricher.params_schema || []
  if (schema.some((p: any) => p?.name === 'authorized')) return true
  const n = (enricher.name || '').toLowerCase()
  return (
    n.includes('_nmap') ||
    n.includes('_wafw00f') ||
    n.includes('_artex') ||
    n.includes('_xalgorix') ||
    n.includes('_redwitness') ||
    n.includes('_scan_cvengine') ||
    n.includes('_verify_http')
  )
}

export function classifyEnricherVector(enricher: Enricher, family: EntityFamily): string {
  const name = (enricher.name || '').toLowerCase()
  const validIds = new Set(VECTORS_BY_FAMILY[family].map((v) => v.id))

  // Finding family maps generic property extractors into finding_extract
  if (family === 'finding' && (name === 'entities_in_properties' || name === 'entities_in_properties_llm')) {
    return 'finding_extract'
  }

  const explicit = ENRICHER_TO_VECTOR[name]
  if (explicit && validIds.has(explicit)) return explicit

  if (name.startsWith('machine_') && validIds.has('machines')) return 'machines'

  if (family === 'finding') {
    if (name.includes('cve') || name.includes('epss') || name.includes('kev')) return 'finding_context'
    if (name.includes('verify') || name.includes('probe') || name.includes('scan')) return 'finding_verify'
    if (name.includes('triage') || name.includes('llm') || name.includes('dojo')) return 'finding_triage'
    if (name.includes('exploit') || name.includes('poc')) return 'finding_exploit'
    return 'finding_extract'
  }

  if (family === 'identity') {
    if (name.includes('breach') || name.includes('hudsonrock') || name.includes('dehashed')) return 'id_breach'
    if (name.includes('org') || name.includes('domain') || name.includes('pgp')) return 'id_org'
    if (name.includes('phone') || name.includes('carrier')) return 'id_comms'
    if (name.includes('entities_in_properties')) return 'triage'
    return 'id_discovery'
  }

  if (family === 'corporate') {
    if (name.includes('gleif') || name.includes('legal') || name.includes('info')) return 'corp_registry'
    if (name.includes('domain') || name.includes('asn') || name.includes('crtsh')) return 'corp_infra'
    if (name.includes('people') || name.includes('email') || name.includes('staff')) return 'corp_people'
    if (name.includes('entities_in_properties')) return 'triage'
    return 'corp_brand'
  }

  if (family === 'crypto') {
    if (name.includes('ofac') || name.includes('sanction') || name.includes('abuse') || name.includes('tag')) {
      return 'crypto_attr'
    }
    if (name.includes('osint') || name.includes('github') || name.includes('mention')) return 'crypto_osint'
    if (name.includes('entities_in_properties')) return 'triage'
    return 'crypto_flow'
  }

  // Infra fallback
  if (name.includes('otx') || name.includes('urlhaus') || name.includes('blacklist') || name.includes('greynoise')) {
    return 'TA0011'
  }
  if (name.includes('breach') || name.includes('dehashed') || name.includes('hudsonrock')) return 'TA0006'
  if (
    name.includes('cve') ||
    name.includes('vuln') ||
    name.includes('takeover') ||
    name.includes('port') ||
    name.includes('tls') ||
    name.includes('header') ||
    name.includes('waf') ||
    isActiveEnricher(enricher)
  ) {
    return 'TA0001'
  }
  if (name.includes('asn') || name.includes('cidr') || name.includes('tld') || name.includes('peer')) {
    return 'TA0042'
  }
  if (name.includes('dojo') || name.includes('entities_in_properties') || name.includes('n8n')) {
    return 'triage'
  }
  return 'TA0043'
}

export function groupEnrichersByVector(
  enrichers: Enricher[],
  nodeType: string | null | undefined,
  options?: { hideEmpty?: boolean }
): { family: EntityFamily; familyLabel: string; groups: VectorGroup[] } {
  const family = getEntityFamily(nodeType)
  const defs = VECTORS_BY_FAMILY[family]
  const buckets = new Map<string, Enricher[]>()
  for (const d of defs) buckets.set(d.id, [])

  for (const enr of enrichers) {
    const vid = classifyEnricherVector(enr, family)
    const list = buckets.get(vid)
    if (list) list.push(enr)
  }

  const groups: VectorGroup[] = []
  for (const vector of defs) {
    const list = buckets.get(vector.id) || []
    // Hide the "machines" bucket if this node type doesn't have machines (e.g., CVE or ASN)
    if (vector.id === 'machines' && list.length === 0) continue
    if (options?.hideEmpty && list.length === 0) continue
    // Sort passive first, then alphabetically
    list.sort((a, b) => {
      const aAct = isActiveEnricher(a) ? 1 : 0
      const bAct = isActiveEnricher(b) ? 1 : 0
      if (aAct !== bAct) return aAct - bAct
      return (a.name || '').localeCompare(b.name || '')
    })
    groups.push({ vector, enrichers: list })
  }

  return { family, familyLabel: FAMILY_LABELS[family], groups }
}
