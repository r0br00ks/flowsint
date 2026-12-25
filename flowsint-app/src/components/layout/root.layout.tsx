import { type ReactNode, useEffect, useMemo, useRef, useState } from 'react'
import type { ImperativePanelHandle } from 'react-resizable-panels'
import { X } from 'lucide-react'
import { Sidebar } from './sidebar'
import { TopNavbar } from './top-navbar'
import SecondaryNavigation from './secondary-navigation'
import { ConfirmContextProvider } from '@/components/use-confirm-dialog'
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from '../ui/resizable'
import { PersistentLogPanel } from './persistent-log-panel'
import { useLayoutStore } from '@/stores/layout-store'
import NotesPanel from '../analyses/notes-panel'
import { useKeyboardShortcut } from '@/hooks/use-keyboard-shortcut'
import { useParams } from '@tanstack/react-router'
import DetailsPanel from '../sketches/details-panel/details-panel'
import EdgeDetailsPanel from '../sketches/details-panel/edge-details-panel'
import { useGraphStore } from '@/stores/graph-store'

interface LayoutProps {
  children: ReactNode
}

export default function RootLayout({ children }: LayoutProps) {
  const isOpenConsole = useLayoutStore((s) => s.isOpenConsole)
  const toggleConsole = useLayoutStore((s) => s.toggleConsole)
  const isOpenPanel = useLayoutStore((s) => s.isOpenPanel)
  const isOpenAnalysis = useLayoutStore((s) => s.isOpenAnalysis)
  const toggleAnalysis = useLayoutStore((s) => s.toggleAnalysis)
  const togglePanel = useLayoutStore((s) => s.togglePanel)
  const closePanel = useLayoutStore((s) => s.closePanel)
  const openPanel = useLayoutStore((s) => s.openPanel)
  const closeDetails = useLayoutStore((s) => s.closeDetails)
  const currentNode = useGraphStore((s) => s.getCurrentNode())
  const currentEdge = useGraphStore((s) => s.getCurrentEdge())
  const setCurrentNodeId = useGraphStore((s) => s.setCurrentNodeId)
  const setCurrentEdgeId = useGraphStore((s) => s.setCurrentEdgeId)
  const { id, type } = useParams({ strict: false })
  const detailsPanelRef = useRef<ImperativePanelHandle>(null)
  const [isMobile, setIsMobile] = useState(
    () => typeof window !== 'undefined' && window.matchMedia('(max-width: 767px)').matches
  )

  useEffect(() => {
    const mq = window.matchMedia('(max-width: 767px)')
    const onChange = (e: MediaQueryListEvent) => setIsMobile(e.matches)
    setIsMobile(mq.matches)
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  // Auto-expand the Details panel whenever a user selects a node or edge if it was previously collapsed
  useEffect(() => {
    if (currentNode || currentEdge) {
      const panel = detailsPanelRef.current
      if (panel && panel.isCollapsed()) {
        panel.expand(28)
      }
    }
  }, [currentNode, currentEdge])

  // Set up keyboard shortcut for chat panel
  useKeyboardShortcut({
    key: 'l',
    ctrlOrCmd: true,
    callback: toggleAnalysis
  })
  useKeyboardShortcut({
    key: 'b',
    ctrlOrCmd: true,
    callback: togglePanel
  })
  useKeyboardShortcut({
    key: 'd',
    ctrlOrCmd: true,
    callback: toggleConsole
  })

  // Memoize the details panel section to prevent unnecessary re-renders (desktop side-by-side only; mobile uses bottom sheet)
  const detailsPanelSection = useMemo(() => {
    if (!id || type != 'graph' || isMobile) return null

    // Priority 1: NotesPanel if isOpenAnalysis is true
    if (isOpenAnalysis) {
      return (
        <>
          <ResizableHandle withHandle />
          <ResizablePanel
            id="details-panel"
            order={4}
            defaultSize={20}
            minSize={16}
            maxSize={40}
            onCollapse={closeDetails}
            onExpand={() => {}} // No auto-open here
            collapsible={true}
            collapsedSize={2}
          >
            <NotesPanel />
          </ResizablePanel>
        </>
      )
    }

    // Priority 2: Show DetailsPanel and/or EdgeDetailsPanel when currentNode/currentEdge exist
    const hasNode = !!currentNode
    const hasEdge = !!currentEdge

    if (hasNode || hasEdge) {
      return (
        <>
          <ResizableHandle withHandle />
          <ResizablePanel
            ref={detailsPanelRef}
            id="details-panel"
            order={4}
            defaultSize={26}
            minSize={18}
            maxSize={45}
            onCollapse={closeDetails}
            onExpand={() => {}}
            collapsible={true}
            collapsedSize={2}
          >
            {hasNode && hasEdge ? (
              // Both node and edge: show both in a vertical split
              <ResizablePanelGroup direction="vertical" className="h-full">
                <ResizablePanel defaultSize={70} minSize={30}>
                  <DetailsPanel />
                </ResizablePanel>
                <ResizableHandle withHandle />
                <ResizablePanel defaultSize={30} minSize={20}>
                  <EdgeDetailsPanel />
                </ResizablePanel>
              </ResizablePanelGroup>
            ) : hasNode ? (
              // Only node
              <DetailsPanel />
            ) : (
              // Only edge
              <EdgeDetailsPanel />
            )}
          </ResizablePanel>
        </>
      )
    }

    // No panel should be shown
    return null
  }, [id, type, isMobile, currentNode, currentEdge, isOpenAnalysis, closeDetails])

  const mobileDetailsSheet = useMemo(() => {
    if (!isMobile || !id || type != 'graph') return null
    if (!isOpenAnalysis && !currentNode && !currentEdge) return null

    const handleCloseMobile = () => {
      if (isOpenAnalysis) {
        toggleAnalysis()
      } else {
        setCurrentNodeId(null)
        setCurrentEdgeId(null)
      }
    }

    return (
      <div className="md:hidden fixed inset-x-0 bottom-0 z-[60] h-[72dvh] bg-card border-t border-border rounded-t-xl shadow-2xl flex flex-col overflow-hidden">
        <div className="flex items-center justify-between px-3 py-2 border-b border-border shrink-0">
          <div className="w-8 h-1 rounded-full bg-muted-foreground/30 mx-auto absolute left-1/2 -translate-x-1/2 top-1.5" />
          <span className="text-xs font-medium text-muted-foreground truncate">
            {isOpenAnalysis
              ? 'Notes'
              : currentNode
                ? `${currentNode.nodeLabel} (${currentNode.nodeType})`
                : 'Relationship Details'}
          </span>
          <button
            type="button"
            onClick={handleCloseMobile}
            className="p-1 rounded-md hover:bg-muted text-muted-foreground hover:text-foreground"
            aria-label="Close panel"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="flex-1 min-h-0 overflow-auto">
          {isOpenAnalysis ? (
            <NotesPanel />
          ) : currentNode ? (
            <DetailsPanel />
          ) : (
            <EdgeDetailsPanel />
          )}
        </div>
      </div>
    )
  }, [
    isMobile,
    id,
    type,
    isOpenAnalysis,
    currentNode,
    currentEdge,
    toggleAnalysis,
    setCurrentNodeId,
    setCurrentEdgeId
  ])

  // Memoize the entire layout content to prevent unnecessary re-renders
  const layoutContent = useMemo(
    () => (
      <div className="flex flex-col h-screen w-screen overflow-hidden">
        {/* Top navbar */}
        <TopNavbar />
        {/* Main layout */}
        <div className="flex grow">
          <Sidebar />
          <ResizablePanelGroup
            autoSaveId="conditional"
            direction="vertical"
            className="flex-1 min-h-0"
          >
            {/* Main content area with optional console */}
            <ResizablePanel order={1} id="main" defaultSize={isOpenConsole ? 70 : 100} minSize={30}>
              <ResizablePanelGroup
                autoSaveId="conditional2"
                direction="vertical"
                className="h-full"
              >
                {/* Main content */}
                <ResizablePanel id="content" order={1} defaultSize={100} minSize={30}>
                  <ResizablePanelGroup
                    direction="horizontal"
                    autoSaveId="conditional3"
                    className="h-full"
                  >
                    {isOpenPanel && (
                      <>
                        <ResizablePanel
                          id="sidebar"
                          className="min-w-64"
                          order={2}
                          defaultSize={20}
                          minSize={16}
                          maxSize={30}
                          onCollapse={closePanel}
                          onExpand={openPanel}
                          collapsible={true}
                          collapsedSize={0}
                        >
                          <div className="h-full flex flex-col overflow-hidden bg-card">
                            <SecondaryNavigation />
                          </div>
                        </ResizablePanel>
                        <ResizableHandle />
                      </>
                    )}
                    <ResizablePanel className="h-full w-full" id="children" order={3}>
                      <>{children}</>
                    </ResizablePanel>
                    {detailsPanelSection}
                  </ResizablePanelGroup>
                </ResizablePanel>

                {/* Console panel with status bar - uses PersistentLogPanel to maintain state */}
                <PersistentLogPanel />
              </ResizablePanelGroup>
            </ResizablePanel>
          </ResizablePanelGroup>
        </div>
        {mobileDetailsSheet}
      </div>
    ),
    [
      isOpenConsole,
      isOpenPanel,
      children,
      detailsPanelSection,
      mobileDetailsSheet,
      closePanel,
      openPanel
    ]
  )

  return <ConfirmContextProvider>{layoutContent}</ConfirmContextProvider>
}
