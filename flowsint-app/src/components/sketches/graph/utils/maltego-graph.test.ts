import { describe, expect, it } from 'vitest'
import type { GraphEdge, GraphNode } from '@/types'
import {
  isGroupCardNode,
  resolveEdgeLabel,
  resolveNodeVisualSpec
} from './maltego-visuals'
import {
  computeCollapsedTreeGraph,
  computeOrganizedTreeLayout,
  GROUP_CARD_PREFIX
} from './tree-layout'

function makeNode(
  id: string,
  nodeType: string,
  label = id,
  nodeProperties: Record<string, unknown> = {}
): GraphNode {
  return {
    id,
    nodeType,
    nodeLabel: label,
    nodeProperties,
    nodeSize: 5,
    nodeColor: null,
    nodeIcon: null,
    nodeImage: null,
    nodeFlag: null,
    nodeShape: null,
    nodeMetadata: {},
    x: 0,
    y: 0
  }
}

function makeEdge(source: string, target: string, label = 'RELATED_TO'): GraphEdge {
  return {
    id: `${source}->${target}:${label}`,
    source,
    target,
    label
  }
}

describe('maltego-visuals', () => {
  it('maps every required entity type and finding_type to a distinct icon & color', () => {
    const requiredTypes = [
      'domain',
      'dns',
      'ns',
      'website',
      'ip',
      'cidr',
      'asn',
      'location',
      'database',
      'document',
      'switch_router',
      'iot_camera',
      'web_server',
      'exposed_host',
      'wallet',
      'email',
      'phone',
      'person',
      'social',
      'breach',
      'technology',
      'cve',
      'exploit',
      'open_port',
      'finding',
      'organization'
    ]

    for (const type of requiredTypes) {
      const spec = resolveNodeVisualSpec(makeNode('n1', type))
      expect(spec.icon).toBeTruthy()
      expect(spec.color).toMatch(/^#[0-9a-f]{6}$/i)
      expect(spec.key).toBe(type)
    }
  })

  it('prefers finding_type and device_type over generic nodeType', () => {
    const docFinding = makeNode('f1', 'finding', 'report.pdf', { finding_type: 'document' })
    expect(resolveNodeVisualSpec(docFinding).key).toBe('document')

    const cameraIp = makeNode('ip1', 'ip', '1.2.3.4', { device_type: 'iot_camera' })
    expect(resolveNodeVisualSpec(cameraIp).key).toBe('iot_camera')
  })

  it('falls back cleanly for unknown custom types', () => {
    const custom = makeNode('c1', 'quantum_toaster')
    const spec = resolveNodeVisualSpec(custom)
    expect(spec.icon).toBe('Box')
    expect(spec.label).toBe('Quantum Toaster')
  })

  it('resolves edge labels from label, transform fields, caption, or type', () => {
    expect(resolveEdgeLabel({ label: 'RESOLVED_TO' })).toBe('RESOLVED_TO')
    expect(
      resolveEdgeLabel({ label: '', source_transform: 'crt.sh' } as unknown as GraphEdge &
        Record<string, unknown>)
    ).toBe('crt.sh')
    expect(resolveEdgeLabel({ label: '', caption: 'From WHOIS' })).toBe('From WHOIS')
    expect(resolveEdgeLabel({ label: '', type: 'HAS_IP' })).toBe('HAS_IP')
    expect(resolveEdgeLabel({ label: '' })).toBe('')
  })
})

describe('tree-layout', () => {
  it('pins root target at the top and fans children into clean horizontal depth rows', () => {
    const nodes = [
      makeNode('root', 'domain', 'example.com'),
      makeNode('ip1', 'ip', '1.1.1.1'),
      makeNode('ip2', 'ip', '2.2.2.2'),
      makeNode('port1', 'open_port', '443')
    ]
    const edges = [
      makeEdge('root', 'ip1', 'RESOLVES_TO'),
      makeEdge('root', 'ip2', 'RESOLVES_TO'),
      makeEdge('ip1', 'port1', 'HAS_PORT')
    ]

    const layouted = computeOrganizedTreeLayout(nodes, edges, {
      nodeSpacing: 50,
      rowSpacing: 80
    })
    const byId = new Map(layouted.map((n) => [n.id, n]))

    const root = byId.get('root')!
    const ip1 = byId.get('ip1')!
    const ip2 = byId.get('ip2')!
    const port1 = byId.get('port1')!

    expect(ip1.y).toBe(ip2.y)
    expect(ip1.y).toBeGreaterThan(root.y)
    expect(port1.y).toBeGreaterThan(ip1.y)
    expect(ip1.x).not.toBe(ip2.x)
    expect(root.fx).toBe(root.x)
    expect(root.fy).toBe(root.y)
  })

  it('does not collapse 15 or fewer same-type leaf nodes', () => {
    const nodes = [
      makeNode('root', 'domain', 'example.com'),
      ...Array.from({ length: 15 }, (_, i) => makeNode(`dns-${i}`, 'dns', `sub${i}.example.com`))
    ]
    const edges = Array.from({ length: 15 }, (_, i) => makeEdge('root', `dns-${i}`, 'SUBDOMAIN'))

    const result = computeCollapsedTreeGraph(nodes, edges, { threshold: 15 })
    expect(result.collapsedGroupCount).toBe(0)
    expect(result.nodes).toHaveLength(16)
  })

  it('collapses >15 same-type leaf nodes into an expandable group card and restores on expand', () => {
    const nodes = [
      makeNode('root', 'domain', 'example.com'),
      ...Array.from({ length: 20 }, (_, i) => makeNode(`dns-${i}`, 'dns', `sub${i}.example.com`))
    ]
    const edges = Array.from({ length: 20 }, (_, i) => makeEdge('root', `dns-${i}`, 'SUBDOMAIN'))

    const collapsed = computeCollapsedTreeGraph(nodes, edges, { threshold: 15 })
    expect(collapsed.collapsedGroupCount).toBe(1)
    expect(collapsed.nodes).toHaveLength(2)

    const card = collapsed.nodes.find((n) => isGroupCardNode(n))!
    expect(card.id).toBe(`${GROUP_CARD_PREFIX}root:dns`)
    expect(card.nodeLabel).toBe('DNS (20)')
    expect(collapsed.edges[0].label).toBe('SUBDOMAIN')

    const expanded = computeCollapsedTreeGraph(nodes, edges, {
      threshold: 15,
      expandedGroupIds: new Set([card.id])
    })
    expect(expanded.collapsedGroupCount).toBe(0)
    expect(expanded.nodes).toHaveLength(21)
  })
})
