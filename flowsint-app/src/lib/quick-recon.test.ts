import { describe, it, expect } from 'vitest'
import { detectQuickTarget, getMachineForNodeType } from './quick-recon'

describe('detectQuickTarget', () => {
  it('detects domains, URLs, IPs, emails, and usernames', () => {
    expect(detectQuickTarget('trupanion.com')).toEqual({
      nodeType: 'domain',
      label: 'trupanion.com',
      properties: { domain: 'trupanion.com' },
      machine: 'machine_domain_recon'
    })
    expect(detectQuickTarget('https://trupanion.com/plans')).toEqual({
      nodeType: 'website',
      label: 'https://trupanion.com/plans',
      properties: { url: 'https://trupanion.com/plans' },
      machine: 'machine_website_recon'
    })
    expect(detectQuickTarget('104.18.128.44')).toEqual({
      nodeType: 'ip',
      label: '104.18.128.44',
      properties: { address: '104.18.128.44' },
      machine: 'machine_ip_recon'
    })
    expect(detectQuickTarget('Security@Trupanion.com')).toEqual({
      nodeType: 'email',
      label: 'security@trupanion.com',
      properties: { email: 'security@trupanion.com' },
      machine: 'machine_email_recon'
    })
    expect(detectQuickTarget('r0br00ks')).toEqual({
      nodeType: 'username',
      label: 'r0br00ks',
      properties: { value: 'r0br00ks' },
      machine: 'machine_username_recon'
    })
    expect(detectQuickTarget('   ')).toBeNull()
    expect(detectQuickTarget('two words')).toBeNull()
  })

  it('maps Flowsint node types to 1-click expand machines', () => {
    expect(getMachineForNodeType('domain')).toBe('machine_domain_recon')
    expect(getMachineForNodeType('Website')).toBe('machine_website_recon')
    expect(getMachineForNodeType('organization')).toBe('organization_to_domains_crtsh_org')
    expect(getMachineForNodeType('technology')).toBe('technology_to_cves_hexbrain')
    expect(getMachineForNodeType('cve')).toBe('cve_to_epss_kev')
    expect(getMachineForNodeType('finding')).toBe('finding_to_entities')
    expect(getMachineForNodeType('unknown_type')).toBeNull()
  })
})
