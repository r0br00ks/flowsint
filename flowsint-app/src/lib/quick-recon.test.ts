import { describe, it, expect } from 'vitest'
import { detectQuickTarget, getMachineForNodeType } from './quick-recon'

describe('detectQuickTarget', () => {
  it('auto-detects targets with fast L2 discovery and direct image URLs', () => {
    expect(detectQuickTarget('trupanion.com')).toMatchObject({
      nodeType: 'domain',
      label: 'trupanion.com',
      machine: 'machine_run_all_domain',
      depth: '2'
    })
    expect(detectQuickTarget('https://trupanion.com/plans')).toMatchObject({
      nodeType: 'website',
      machine: 'machine_run_all_website',
      depth: '2'
    })
    expect(detectQuickTarget('https://example.com/street-photo.jpg')).toMatchObject({
      nodeType: 'image',
      machine: 'machine_run_all_image',
      depth: '2'
    })
    expect(detectQuickTarget('104.18.128.44')).toMatchObject({
      nodeType: 'ip',
      machine: 'machine_run_all_ip',
      depth: '2'
    })
    expect(detectQuickTarget('Security@Trupanion.com')).toMatchObject({
      nodeType: 'email',
      label: 'security@trupanion.com',
      machine: 'machine_run_all_email',
      depth: '2'
    })
    expect(detectQuickTarget('bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh')).toMatchObject({
      nodeType: 'cryptowallet',
      machine: 'machine_run_all_cryptowallet',
      depth: '2'
    })
    expect(detectQuickTarget('0x742d35Cc6634C0532925a3b844Bc454e4438f44e')).toMatchObject({
      nodeType: 'cryptowallet',
      machine: 'machine_run_all_cryptowallet',
      depth: '2'
    })
    expect(detectQuickTarget('CVE-2024-12345')).toMatchObject({
      nodeType: 'cve',
      machine: 'machine_run_all_cve',
      depth: '2'
    })
    expect(detectQuickTarget('AS13335')).toMatchObject({
      nodeType: 'asn',
      label: 'AS13335',
      machine: 'machine_run_all_asn',
      depth: '2'
    })
    expect(detectQuickTarget('@r0br00ks')).toMatchObject({
      nodeType: 'username',
      label: 'r0br00ks',
      machine: 'machine_run_all_username',
      depth: '2'
    })
    expect(detectQuickTarget('Techbrooks')).toMatchObject({
      nodeType: 'organization',
      label: 'Techbrooks',
      machine: 'machine_run_all_organization',
      depth: '2'
    })
    expect(detectQuickTarget('Trupanion Inc')).toMatchObject({
      nodeType: 'organization',
      label: 'Trupanion Inc',
      machine: 'machine_run_all_organization',
      depth: '2'
    })
    expect(detectQuickTarget('John Smith', 'individual')).toMatchObject({
      nodeType: 'individual',
      label: 'John Smith',
      machine: 'machine_run_all_individual',
      depth: '2'
    })
    expect(detectQuickTarget('   ')).toBeNull()
  })

  it('maps Flowsint node types to dynamic RunAll machines', () => {
    expect(getMachineForNodeType('domain')).toBe('machine_run_all_domain')
    expect(getMachineForNodeType('Website')).toBe('machine_run_all_website')
    expect(getMachineForNodeType('organization')).toBe('machine_run_all_organization')
    expect(getMachineForNodeType('cryptowallet')).toBe('machine_run_all_cryptowallet')
    expect(getMachineForNodeType('finding')).toBe('machine_run_all_finding')
    expect(getMachineForNodeType('unknown_type')).toBeNull()
  })
})
