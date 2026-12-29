import type { GraphEdge, GraphNode } from '@/types'
import {
  formatTypeLabel,
  getEffectiveNodeTypeKey,
  resolveEdgeLabel,
  resolveNodeVisualSpec
} from './maltego-visuals'

export const GROUP_CARD_PREFIX = '__group__:'
export const DEFAULT_GROUP_THRESHOLD = 15

const ROOT_TYPE_PRIORITY: Record<string, number> = {
  domain: 0,
  organization: 1,
  org: 1,
  legalentity: 1,
  person: 2,
  individual: 2,
  website: 3,
  ip: 4,
  email: 5
}

const getEndpointId = (endpoint: string | { id: string }): string =>
  typeof endpoint === 'object' ? endpoint.id : endpoint

export interface CollapseOptions {
  /** Collapse when a parent has more than this many same-type leaf nodes (default: 15) */
  threshold?: number
  /** Synthetic group node IDs the user has clicked to expand */
  expandedGroupIds?: ReadonlySet<string>
  /** Number of preview labels shown on the group card */
  previewLimit?: number
}

export interface CollapsedGraphResult {
  nodes: GraphNode[]
  edges: GraphEdge[]
  collapsedGroupCount: number
}

/**
 * Pure projection: collapses large fan-outs (>threshold same-type leaf children
 * from a single parent) into compact expandable group card nodes.
 * Never mutates the input arrays or objects.
 */
export function computeCollapsedTreeGraph(
  nodes: GraphNode[],
  edges: GraphEdge[],
  options: CollapseOptions = {}
): CollapsedGraphResult {
  const threshold = options.threshold ?? DEFAULT_GROUP_THRESHOLD
  const expandedGroupIds = options.expandedGroupIds ?? new Set<string>()
  const previewLimit = options.previewLimit ?? 4

  if (nodes.length <= threshold || edges.length === 0) {
    return { nodes, edges, collapsedGroupCount: 0 }
  }

  const nodeById = new Map<string, GraphNode>(nodes.map((n) => [n.id, n]))
  const outgoing = new Map<string, string[]>()
  const incoming = new Map<string, string[]>()
  const edgeByPair = new Map<string, GraphEdge[]>()

  for (const edge of edges) {
    const src = getEndpointId(edge.source)
    const tgt = getEndpointId(edge.target)
    if (!nodeById.has(src) || !nodeById.has(tgt) || src === tgt) continue

    if (!outgoing.has(src)) outgoing.set(src, [])
    outgoing.get(src)!.push(tgt)

    if (!incoming.has(tgt)) incoming.set(tgt, [])
    incoming.get(tgt)!.push(src)

    const pairKey = `${src}\u0000${tgt}`
    if (!edgeByPair.has(pairKey)) edgeByPair.set(pairKey, [])
    edgeByPair.get(pairKey)!.push(edge)
  }

  // A collapsible leaf node has no outgoing edges and exactly one distinct parent
  const isPureLeaf = (nodeId: string): string | null => {
    const out = outgoing.get(nodeId)
    if (out && out.length > 0) return null
    const parents = incoming.get(nodeId)
    if (!parents || parents.length === 0) return null
    const uniqueParents = new Set(parents)
    if (uniqueParents.size !== 1) return null
    return parents[0]
  }

  // Group pure leaves by (parentId, effectiveTypeKey)
  const groups = new Map<string, { parentId: string; typeKey: string; members: GraphNode[] }>()
  for (const node of nodes) {
    const parentId = isPureLeaf(node.id)
    if (!parentId) continue
    const typeKey = getEffectiveNodeTypeKey(node)
    const groupKey = `${GROUP_CARD_PREFIX}${parentId}:${typeKey}`
    if (expandedGroupIds.has(groupKey)) continue
    if (!groups.has(groupKey)) {
      groups.set(groupKey, { parentId, typeKey, members: [] })
    }
    groups.get(groupKey)!.members.push(node)
  }

  const hiddenNodeIds = new Set<string>()
  const syntheticNodes: GraphNode[] = []
  const syntheticEdges: GraphEdge[] = []
  let collapsedGroupCount = 0

  for (const [groupKey, group] of groups.entries()) {
    if (group.members.length <= threshold) continue

    collapsedGroupCount++
    const sortedMembers = [...group.members].sort((a, b) =>
      (a.nodeLabel || a.id).localeCompare(b.nodeLabel || b.id)
    )
    const memberIds = sortedMembers.map((m) => m.id)
    memberIds.forEach((id) => hiddenNodeIds.add(id))

    const sampleNode = sortedMembers[0]
    const spec = resolveNodeVisualSpec(sampleNode)
    const displayType = spec.label || formatTypeLabel(group.typeKey)
    const previewItems = sortedMembers
      .slice(0, previewLimit)
      .map((m) => m.nodeLabel || m.id)

    // Pick the most common edge label linking parent → members
    const labelCounts = new Map<string, number>()
    for (const member of sortedMembers) {
      const pairEdges = edgeByPair.get(`${group.parentId}\u0000${member.id}`) || []
      for (const e of pairEdges) {
        const lbl = resolveEdgeLabel(e as GraphEdge & Record<string, unknown>)
        if (lbl) labelCounts.set(lbl, (labelCounts.get(lbl) || 0) + 1)
      }
    }
    let dominantLabel = ''
    let bestCount = 0
    for (const [lbl, cnt] of labelCounts.entries()) {
      if (cnt > bestCount) {
        dominantLabel = lbl
        bestCount = cnt
      }
    }

    syntheticNodes.push({
      id: groupKey,
      nodeType: group.typeKey,
      nodeLabel: `${displayType} (${sortedMembers.length})`,
      nodeColor: spec.color,
      nodeIcon: spec.icon,
      nodeImage: null,
      nodeFlag: null,
      nodeShape: 'square',
      nodeSize: 7,
      nodeProperties: {
        __isGroupCard: true,
        groupKey,
        parentId: group.parentId,
        childType: group.typeKey,
        count: sortedMembers.length,
        previewItems,
        memberIds
      },
      nodeMetadata: {},
      x: sampleNode.x ?? 0,
      y: sampleNode.y ?? 0
    })

    syntheticEdges.push({
      id: `edge:${groupKey}`,
      source: group.parentId,
      target: groupKey,
      label: dominantLabel || `${sortedMembers.length} ${displayType}`
    })
  }

  if (collapsedGroupCount === 0) {
    return { nodes, edges, collapsedGroupCount: 0 }
  }

  const keptNodes = nodes.filter((n) => !hiddenNodeIds.has(n.id))
  const keptEdges = edges.filter(
    (e) => !hiddenNodeIds.has(getEndpointId(e.source)) && !hiddenNodeIds.has(getEndpointId(e.target))
  )

  return {
    nodes: [...keptNodes, ...syntheticNodes],
    edges: [...keptEdges, ...syntheticEdges],
    collapsedGroupCount
  }
}

export interface TreeLayoutOptions {
  /** Horizontal gap between sibling nodes/subtrees (default: 46) */
  nodeSpacing?: number
  /** Vertical gap between depth rows (default: 72) */
  rowSpacing?: number
  /** Horizontal gap between disconnected trees (default: 80) */
  componentGap?: number
}

/**
 * Computes a deterministic, top-down Maltego-style Organized Tree layout:
 * - Root targets pinned at depth 0 (top row)
 * - Children fanned out into clean horizontal rows by BFS depth
 * - Same-type siblings grouped adjacently for fast visual scanning
 * - Disconnected components placed cleanly to the right without overlap
 */
export function computeOrganizedTreeLayout(
  nodes: GraphNode[],
  edges: GraphEdge[],
  options: TreeLayoutOptions = {}
): GraphNode[] {
  if (nodes.length === 0) return []

  const nodeSpacing = options.nodeSpacing ?? 46
  const rowSpacing = options.rowSpacing ?? 72
  const componentGap = options.componentGap ?? 80

  const nodeById = new Map<string, GraphNode>(nodes.map((n) => [n.id, n]))
  const outgoing = new Map<string, string[]>()
  const inDegree = new Map<string, number>()

  for (const node of nodes) {
    outgoing.set(node.id, [])
    inDegree.set(node.id, 0)
  }

  for (const edge of edges) {
    const src = getEndpointId(edge.source)
    const tgt = getEndpointId(edge.target)
    if (!nodeById.has(src) || !nodeById.has(tgt) || src === tgt) continue
    outgoing.get(src)!.push(tgt)
    inDegree.set(tgt, (inDegree.get(tgt) || 0) + 1)
  }

  // Sort nodes to pick deterministic roots: lowest in-degree, then preferred root type, then highest out-degree
  const candidateRoots = [...nodes].sort((a, b) => {
    const inDiff = (inDegree.get(a.id) || 0) - (inDegree.get(b.id) || 0)
    if (inDiff !== 0) return inDiff
    const pA = ROOT_TYPE_PRIORITY[getEffectiveNodeTypeKey(a)] ?? 99
    const pB = ROOT_TYPE_PRIORITY[getEffectiveNodeTypeKey(b)] ?? 99
    if (pA !== pB) return pA - pB
    const outDiff = (outgoing.get(b.id)?.length || 0) - (outgoing.get(a.id)?.length || 0)
    if (outDiff !== 0) return outDiff
    return (a.nodeLabel || a.id).localeCompare(b.nodeLabel || b.id)
  })

  // Build spanning forest via BFS from roots
  const visited = new Set<string>()
  const childrenMap = new Map<string, string[]>()
  const roots: string[] = []
  const depthMap = new Map<string, number>()

  const bfsFrom = (startId: string) => {
    roots.push(startId)
    const queue: string[] = [startId]
    visited.add(startId)
    depthMap.set(startId, 0)

    while (queue.length > 0) {
      const current = queue.shift()!
      const currentDepth = depthMap.get(current) || 0
      const neighbors = outgoing.get(current) || []

      // Group children by type then label for Maltego-like horizontal rows
      const sortedNeighbors = [...neighbors].sort((aId, bId) => {
        const na = nodeById.get(aId)!
        const nb = nodeById.get(bId)!
        const ta = getEffectiveNodeTypeKey(na)
        const tb = getEffectiveNodeTypeKey(nb)
        if (ta !== tb) return ta.localeCompare(tb)
        return (na.nodeLabel || na.id).localeCompare(nb.nodeLabel || nb.id)
      })

      for (const nextId of sortedNeighbors) {
        if (visited.has(nextId)) continue
        visited.add(nextId)
        depthMap.set(nextId, currentDepth + 1)
        if (!childrenMap.has(current)) childrenMap.set(current, [])
        childrenMap.get(current)!.push(nextId)
        queue.push(nextId)
      }
    }
  }

  for (const node of candidateRoots) {
    if (!visited.has(node.id)) {
      bfsFrom(node.id)
    }
  }

  // Compute subtree widths bottom-up (extra width for group cards)
  const getNodeWidth = (nodeId: string): number => {
    const n = nodeById.get(nodeId)
    if (n?.nodeProperties?.__isGroupCard) return nodeSpacing * 2.1
    return nodeSpacing
  }

  const subtreeWidth = new Map<string, number>()
  const computeWidth = (nodeId: string): number => {
    const kids = childrenMap.get(nodeId) || []
    const ownW = getNodeWidth(nodeId)
    if (kids.length === 0) {
      subtreeWidth.set(nodeId, ownW)
      return ownW
    }
    const totalKidsW = kids.reduce((sum, id) => sum + computeWidth(id), 0)
    const width = Math.max(ownW, totalKidsW)
    subtreeWidth.set(nodeId, width)
    return width
  }

  roots.forEach((rootId) => computeWidth(rootId))

  // Place each subtree recursively, centered over its children
  const positions = new Map<string, { x: number; y: number }>()
  const place = (nodeId: string, leftX: number, depth: number) => {
    const width = subtreeWidth.get(nodeId) || nodeSpacing
    const centerX = leftX + width / 2
    const y = depth * rowSpacing
    positions.set(nodeId, { x: centerX, y })

    const kids = childrenMap.get(nodeId) || []
    if (kids.length === 0) return

    const totalKidsW = kids.reduce((sum, id) => sum + (subtreeWidth.get(id) || nodeSpacing), 0)
    let cursorX = centerX - totalKidsW / 2
    for (const kidId of kids) {
      const kidW = subtreeWidth.get(kidId) || nodeSpacing
      place(kidId, cursorX, depth + 1)
      cursorX += kidW
    }
  }

  let componentCursorX = 0
  for (const rootId of roots) {
    const w = subtreeWidth.get(rootId) || nodeSpacing
    place(rootId, componentCursorX, 0)
    componentCursorX += w + componentGap
  }

  // Center the entire layout horizontally around x=0 and pin root row near top
  const xs = Array.from(positions.values()).map((p) => p.x)
  const ys = Array.from(positions.values()).map((p) => p.y)
  const midX = (Math.min(...xs) + Math.max(...xs)) / 2
  const midY = (Math.min(...ys) + Math.max(...ys)) / 2

  return nodes.map((node) => {
    const pos = positions.get(node.id) ?? { x: 0, y: 0 }
    const x = pos.x - midX
    const y = pos.y - midY
    return {
      ...node,
      x,
      y,
      fx: x,
      fy: y
    }
  })
}
