import { GraphNode, GraphEdge } from '@/types'
import { ItemType } from '@/stores/node-display-settings'
import { CONSTANTS, GRAPH_COLORS } from './constants'
import { GraphData } from './types'

export interface LiveNodePosition {
  x: number
  y: number
  vx?: number
  vy?: number
}

interface TransformGraphDataParams {
  nodes: GraphNode[]
  edges: GraphEdge[]
  nodeColors: Record<ItemType, string>
  pinPositions?: boolean
  previousPositions?: Map<string, LiveNodePosition>
}

export const transformGraphData = ({
  nodes,
  edges,
  nodeColors,
  pinPositions = true,
  previousPositions
}: TransformGraphDataParams): GraphData => {
  // Build parent lookup from edges so brand-new SSE nodes spawn right at their parent bubble and pop out
  const parentPosById = new Map<string, LiveNodePosition>()
  if (previousPositions && previousPositions.size > 0) {
    for (const edge of edges) {
      const src = typeof edge.source === 'object' ? (edge.source as { id: string }).id : edge.source
      const tgt = typeof edge.target === 'object' ? (edge.target as { id: string }).id : edge.target
      const srcPos = previousPositions.get(src)
      const tgtPos = previousPositions.get(tgt)
      if (srcPos && !previousPositions.has(tgt) && !parentPosById.has(tgt)) {
        parentPosById.set(tgt, srcPos)
      } else if (tgtPos && !previousPositions.has(src) && !parentPosById.has(src)) {
        parentPosById.set(src, tgtPos)
      }
    }
  }

  let newSpawnIdx = 0
  const transformedNodes = nodes.map((node) => {
    const type = node.nodeType as ItemType
    const baseNodeSize = CONSTANTS.NODE_DEFAULT_SIZE
    const nodeSize = node.nodeSize || baseNodeSize
    const prev = previousPositions?.get(node.id)
    const parentPos = !prev ? parentPosById.get(node.id) : undefined

    let x = node.x
    let y = node.y
    let vx: number | undefined
    let vy: number | undefined

    if (prev) {
      x = prev.x
      y = prev.y
      vx = prev.vx
      vy = prev.vy
    } else if (!pinPositions && parentPos) {
      // Spawn new child bubble radially around its parent with a gentle outward pop-out velocity
      const angle = (newSpawnIdx++ * 2.39996) % (Math.PI * 2) // golden angle for even spread
      const dist = 16
      x = parentPos.x + Math.cos(angle) * dist
      y = parentPos.y + Math.sin(angle) * dist
      vx = Math.cos(angle) * 3.5
      vy = Math.sin(angle) * 3.5
    }

    const transformed = {
      ...node,
      x,
      y,
      ...(vx !== undefined ? { vx } : {}),
      ...(vy !== undefined ? { vy } : {}),
      nodeLabel: node.nodeLabel || node.id,
      nodeColor: node.nodeColor || nodeColors[type] || GRAPH_COLORS.NODE_DEFAULT,
      nodeSize: nodeSize,
      val: (nodeSize * CONSTANTS.ZOOMED_OUT_SIZE_MULTIPLIER) / 5,
      neighbors: [] as any[],
      links: [] as any[]
    } as any

    if (pinPositions && x !== undefined && y !== undefined) {
      transformed.fx = x
      transformed.fy = y
    }

    return transformed
  })

  const nodeMap = new Map(transformedNodes.map((node) => [node.id, node]))

  // Group edges
  const edgeGroups = new Map<string, GraphEdge[]>()
  edges.forEach((edge) => {
    const key = `${edge.source}-${edge.target}`
    if (!edgeGroups.has(key)) {
      edgeGroups.set(key, [])
    }
    edgeGroups.get(key)!.push(edge)
  })

  const transformedEdges = edges.map((edge) => {
    const key = `${edge.source}-${edge.target}`
    const group = edgeGroups.get(key)!
    const groupIndex = group.indexOf(edge)
    const groupSize = group.length
    const curvature = groupSize > 1 ? (groupIndex - (groupSize - 1) / 2) * 0.2 : 0

    return {
      ...edge,
      edgeLabel: edge.label,
      curvature,
      groupIndex,
      groupSize
    }
  })

  // Build relationships
  const neighborsMap = new Map<string, Set<any>>()
  const linksMap = new Map<string, any[]>()

  transformedEdges.forEach((link) => {
    const sourceNode = nodeMap.get(link.source)
    const targetNode = nodeMap.get(link.target)

    if (sourceNode && targetNode) {
      if (!neighborsMap.has(sourceNode.id)) neighborsMap.set(sourceNode.id, new Set())
      if (!neighborsMap.has(targetNode.id)) neighborsMap.set(targetNode.id, new Set())
      if (!linksMap.has(sourceNode.id)) linksMap.set(sourceNode.id, [])
      if (!linksMap.has(targetNode.id)) linksMap.set(targetNode.id, [])

      neighborsMap.get(sourceNode.id)!.add(targetNode)
      neighborsMap.get(targetNode.id)!.add(sourceNode)

      linksMap.get(sourceNode.id)!.push(link)
      linksMap.get(targetNode.id)!.push(link)
    }
  })

  transformedNodes.forEach((node) => {
    node.neighbors = Array.from(neighborsMap.get(node.id) || [])
    node.links = linksMap.get(node.id) || []
  })
  return {
    nodes: transformedNodes,
    links: transformedEdges
  }
}
