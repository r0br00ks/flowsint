import { describe, it, expect } from 'vitest'
import {
  classifyEnricherVector,
  getEntityFamily,
  groupEnrichersByVector,
  isActiveEnricher
} from './pivot-vectors'
import type { Enricher } from '@/types'

const mk = (name: string, authorized = false): Enricher =>
  ({
    name,
    description: `${name} desc`,
    params_schema: authorized ? [{ name: 'authorized', type: 'select' }] : []
  }) as unknown as Enricher

describe('pivot-vectors', () => {
  it('maps node types to the right entity family', () => {
    expect(getEntityFamily('Domain')).toBe('infra')
    expect(getEntityFamily('ip')).toBe('infra')
    expect(getEntityFamily('Finding')).toBe('finding')
    expect(getEntityFamily('CryptoWallet')).toBe('crypto')
    expect(getEntityFamily('Individual')).toBe('identity')
    expect(getEntityFamily('Organization')).toBe('corporate')
  })

  it('groups domain enrichers under MITRE ATT&CK tactics and marks active tools', () => {
    const enrichers = [
      mk('machine_domain_recon'),
      mk('domain_to_subdomains_passive'),
      mk('domain_to_tld_variants'),
      mk('domain_to_breaches_xposedornot'),
      mk('domain_to_takeover_candidates'),
      mk('domain_to_pentest_artex', true),
      mk('domain_to_otx')
    ]
    const { family, groups } = groupEnrichersByVector(enrichers, 'domain')
    expect(family).toBe('infra')
    const byId = Object.fromEntries(groups.map((g) => [g.vector.id, g.enrichers.map((e) => e.name)]))
    expect(byId.machines).toEqual(['machine_domain_recon'])
    expect(byId.TA0043).toEqual(['domain_to_subdomains_passive'])
    expect(byId.TA0042).toEqual(['domain_to_tld_variants'])
    expect(byId.TA0006).toEqual(['domain_to_breaches_xposedornot'])
    expect(byId.TA0001).toEqual(['domain_to_takeover_candidates', 'domain_to_pentest_artex'])
    expect(byId.TA0011).toEqual(['domain_to_otx'])
    expect(isActiveEnricher(mk('domain_to_pentest_artex', true))).toBe(true)
    expect(isActiveEnricher(mk('domain_to_otx'))).toBe(false)
  })

  it('keeps grayed-out gap slots visible for CryptoWallet and Finding', () => {
    const crypto = groupEnrichersByVector([mk('cryptowallet_to_bitcoin_transactions')], 'CryptoWallet')
    expect(crypto.groups.find((g) => g.vector.id === 'crypto_flow')?.enrichers).toHaveLength(1)
    expect(crypto.groups.find((g) => g.vector.id === 'crypto_attr')?.enrichers).toHaveLength(0)
    expect(crypto.groups.find((g) => g.vector.id === 'crypto_osint')?.enrichers).toHaveLength(0)

    const finding = groupEnrichersByVector(
      [mk('finding_to_entities'), mk('entities_in_properties')],
      'finding'
    )
    expect(finding.groups.find((g) => g.vector.id === 'finding_extract')?.enrichers).toHaveLength(2)
    expect(finding.groups.find((g) => g.vector.id === 'finding_exploit')?.enrichers).toHaveLength(0)
    expect(classifyEnricherVector(mk('finding_to_triage_llm'), 'finding')).toBe('finding_triage')
  })
})
