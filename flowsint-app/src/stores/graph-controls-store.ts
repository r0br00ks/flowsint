import { create } from 'zustand'
import { persist } from 'zustand/middleware'

type ViewType = 'graph' | 'table' | 'map' | 'relationships'
type LayoutType = 'force' | 'hierarchy'
export type GraphViewLayout = 'spider' | 'tree'
type SelectionMode = 'lasso' | 'rectangle'

type GraphControlsStore = {
  view: ViewType
  isSelectorModeActive: boolean
  selectionMode: SelectionMode
  currentLayoutType: LayoutType
  viewLayout: GraphViewLayout
  showEdgeLabels: boolean
  groupSimilarNodes: boolean
  expandedGroupIds: string[]
  bubbleMode: boolean
  physicsPaused: boolean
  zoomToFit: () => void
  zoomIn: () => void
  zoomOut: () => void
  zoomToSelection: () => void
  centerOnNode: (x: number, y: number) => void
  onLayout: (layout: any) => void
  setActions: (actions: Partial<GraphControlsStore>) => void
  refetchGraph: (onSuccess?: () => void) => void
  regenerateLayout: (layoutType: LayoutType) => void
  getViewportCenter: () => { x: number; y: number } | null
  setCurrentLayoutType: (layoutType: LayoutType) => void
  setViewLayout: (layout: GraphViewLayout) => void
  setShowEdgeLabels: (show: boolean) => void
  setGroupSimilarNodes: (enabled: boolean) => void
  toggleGroupExpanded: (groupId: string) => void
  collapseAllGroups: () => void
  setView: (view: 'graph' | 'table' | 'map' | 'relationships') => void
  setIsSelectorModeActive: (active: boolean) => void
  setSelectionMode: (mode: SelectionMode) => void
  setBubbleMode: (enabled: boolean) => void
  setPhysicsPaused: (paused: boolean) => void
}

export const useGraphControls = create<GraphControlsStore>()(
  persist(
    (set) => ({
      view: 'graph',
      isSelectorModeActive: false,
      selectionMode: 'lasso',
      currentLayoutType: 'force',
      viewLayout: 'spider',
      showEdgeLabels: false,
      groupSimilarNodes: true,
      expandedGroupIds: [],
      bubbleMode: true,
      physicsPaused: false,
      zoomToFit: () => {},
      zoomIn: () => {},
      zoomOut: () => {},
      zoomToSelection: () => {},
      centerOnNode: () => {},
      onLayout: () => {},
      setActions: (actions) => set(actions),
      refetchGraph: (_onSuccess) => {},
      regenerateLayout: () => {},
      getViewportCenter: () => null,
      setCurrentLayoutType: (layoutType) => set({ currentLayoutType: layoutType }),
      setViewLayout: (viewLayout) => set({ viewLayout }),
      setShowEdgeLabels: (showEdgeLabels) => set({ showEdgeLabels }),
      setGroupSimilarNodes: (groupSimilarNodes) => set({ groupSimilarNodes }),
      toggleGroupExpanded: (groupId) =>
        set((state) => {
          const exists = state.expandedGroupIds.includes(groupId)
          return {
            expandedGroupIds: exists
              ? state.expandedGroupIds.filter((id) => id !== groupId)
              : [...state.expandedGroupIds, groupId]
          }
        }),
      collapseAllGroups: () => set({ expandedGroupIds: [] }),
      setView: (view) => set({ view }),
      setIsSelectorModeActive: (active) => set({ isSelectorModeActive: active }),
      setSelectionMode: (mode) => set({ selectionMode: mode }),
      setBubbleMode: (enabled) => set({ bubbleMode: enabled }),
      setPhysicsPaused: (paused) => set({ physicsPaused: paused })
    }),
    {
      name: 'graph-controls-storage',
      partialize: (state) => ({
        view: state.view,
        currentLayoutType: state.currentLayoutType,
        viewLayout: state.viewLayout,
        showEdgeLabels: state.showEdgeLabels,
        groupSimilarNodes: state.groupSimilarNodes,
        selectionMode: state.selectionMode,
        bubbleMode: state.bubbleMode
      })
    }
  )
)
