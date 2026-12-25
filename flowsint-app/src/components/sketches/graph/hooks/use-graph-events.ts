import { useCallback, useRef } from 'react'
import { GraphNode, GraphEdge, type GraphViewerRef } from '@/types'
import type { GraphData } from '../utils/types'
import { getMachineForNodeType } from '@/lib/quick-recon'
import { useLaunchEnricher } from '@/hooks/use-launch-enricher'

interface UseGraphEventsParams {
  sketchId?: string
  onNodeClick?: (node: GraphNode, event: MouseEvent) => void
  onNodeRightClick?: (node: GraphNode, event: MouseEvent) => void
  onEdgeRightClick?: (edge: GraphEdge, event: MouseEvent) => void
  onBackgroundClick?: (event?: MouseEvent) => void
  onBackgroundRightClick?: (event: MouseEvent) => void
  autoZoomOnCurrentNode: boolean
  autoZoomOnNode: boolean
  graphRef: React.RefObject<GraphViewerRef>
  edgeMap: Map<string, GraphEdge>
  toggleEdgeSelection: (edge: GraphEdge, multi: boolean) => void
  setCurrentEdgeId: (edgeId: string | null) => void
  clearSelectedEdges: () => void
  saveAllNodePositions: (nodes: GraphNode[]) => void
}

export const useGraphEvents = ({
  sketchId,
  onNodeClick,
  onNodeRightClick,
  onEdgeRightClick,
  onBackgroundClick,
  onBackgroundRightClick,
  autoZoomOnCurrentNode,
  autoZoomOnNode,
  graphRef,
  edgeMap,
  toggleEdgeSelection,
  setCurrentEdgeId,
  clearSelectedEdges,
  saveAllNodePositions
}: UseGraphEventsParams) => {
  const { launchEnricher } = useLaunchEnricher()
  const lastClickRef = useRef<{ id: string; time: number } | null>(null)

  const handleNodeClick = useCallback(
    (node: GraphNode, event: MouseEvent) => {
      const now = Date.now()
      const isDoubleClick =
        lastClickRef.current &&
        lastClickRef.current.id === node.id &&
        now - lastClickRef.current.time < 350

      if (isDoubleClick && sketchId) {
        lastClickRef.current = null
        const machine = getMachineForNodeType(node.nodeType)
        if (machine) {
          void launchEnricher([node.id], machine, sketchId)
          return
        }
      } else {
        lastClickRef.current = { id: node.id, time: now }
      }

      onNodeClick?.(node, event)

      const isMultiSelect = event.ctrlKey || event.shiftKey
      if (autoZoomOnCurrentNode && !isMultiSelect && node?.x && node?.y && graphRef.current) {
        setTimeout(() => {
          if (graphRef.current && autoZoomOnNode) {
            graphRef.current.centerAt(node.x, node.y, 400)
            graphRef.current.zoom(6, 400)
          }
        }, 100)
      }
    },
    [sketchId, launchEnricher, onNodeClick, autoZoomOnCurrentNode, autoZoomOnNode, graphRef]
  )

  const handleNodeRightClick = useCallback(
    (node: GraphNode, event: MouseEvent) => {
      onNodeRightClick?.(node, event)
    },
    [onNodeRightClick]
  )

  const handleEdgeRightClick = useCallback(
    (edge: GraphEdge, event: MouseEvent) => {
      onEdgeRightClick?.(edge, event)
    },
    [onEdgeRightClick]
  )

  const handleEdgeClick = useCallback(
    (edge: GraphEdge, event: MouseEvent) => {
      event.stopPropagation()
      const isMultiSelect = event.ctrlKey || event.shiftKey
      const fullEdge = edgeMap.get(edge.id)

      if (!fullEdge) return

      if (isMultiSelect) {
        toggleEdgeSelection(fullEdge, true)
      } else {
        setCurrentEdgeId(fullEdge.id)
        clearSelectedEdges()
      }
    },
    [toggleEdgeSelection, setCurrentEdgeId, clearSelectedEdges, edgeMap]
  )

  const handleBackgroundClick = useCallback(
    (event: MouseEvent) => {
      onBackgroundClick?.(event)
    },
    [onBackgroundClick]
  )

  const handleBackgroundRightClick = useCallback(
    (event: MouseEvent) => {
      onBackgroundRightClick?.(event)
    },
    [onBackgroundRightClick]
  )

  const handleNodeDragEnd = useCallback(
    (node: GraphNode, graphData: GraphData) => {
      node.fx = node.x
      node.fy = node.y

      if (graphData?.nodes) {
        saveAllNodePositions(graphData.nodes)
      }
    },
    [saveAllNodePositions]
  )

  return {
    handleNodeClick,
    handleNodeRightClick,
    handleEdgeRightClick,
    handleEdgeClick,
    handleBackgroundClick,
    handleBackgroundRightClick,
    handleNodeDragEnd
  }
}
