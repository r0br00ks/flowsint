import { useEffect, useRef } from 'react'
import { useGraphControls } from '@/stores/graph-controls-store'
import { useAuthStore } from '@/stores/auth-store'
import { EventLevel } from '@/types'
import { connectSSE } from '@/api/sse'

const API_URL = import.meta.env.VITE_API_URL ?? ''

export function useGraphRefresh(sketch_id: string | undefined) {
  const refetchGraph = useGraphControls((s) => s.refetchGraph)
  const regenerateLayout = useGraphControls((s) => s.regenerateLayout)
  const currentLayoutType = useGraphControls((s) => s.currentLayoutType)
  const bubbleMode = useGraphControls((s) => s.bubbleMode)
  const token = useAuthStore((s) => s.token)

  // Use refs to avoid reconnecting SSE when functions change
  const refetchGraphRef = useRef(refetchGraph)
  const regenerateLayoutRef = useRef(regenerateLayout)
  const currentLayoutTypeRef = useRef(currentLayoutType)
  const bubbleModeRef = useRef(bubbleMode)

  // Keep refs updated
  useEffect(() => {
    refetchGraphRef.current = refetchGraph
    regenerateLayoutRef.current = regenerateLayout
    currentLayoutTypeRef.current = currentLayoutType
    bubbleModeRef.current = bubbleMode
  }, [refetchGraph, regenerateLayout, currentLayoutType, bubbleMode])

  useEffect(() => {
    if (!sketch_id || !token) return

    let debounceTimer: ReturnType<typeof setTimeout> | null = null

    const dispose = connectSSE({
      url: `${API_URL}/api/events/sketch/${sketch_id}/status/stream`,
      onMessage: (raw) => {
        // Only process status events
        if (raw.event !== 'status') return
        try {
          const event = JSON.parse(raw.data as string) as any
          // Only handle COMPLETED events
          if (event.type === EventLevel.COMPLETED) {
            if (debounceTimer) clearTimeout(debounceTimer)
            debounceTimer = setTimeout(() => {
              const refetch = refetchGraphRef.current
              const regenerate = regenerateLayoutRef.current
              const layoutType = currentLayoutTypeRef.current
              const isBubble = bubbleModeRef.current

              if (typeof refetch !== 'function') return

              // In Bubble / live physics mode, d3-force lays out new nodes smoothly as they stream in.
              // Calling regenerateLayout() throws up the full-screen "Regenerating layout..." lock and resets positions.
              if (isBubble) {
                refetch()
              } else {
                refetch(() => {
                  if (layoutType && typeof regenerate === 'function') {
                    regenerate(layoutType)
                  }
                })
              }
            }, 450)
          }
        } catch (error) {
          console.error('[useGraphRefresh] Failed to parse status payload:', error, raw.data)
        }
      }
    })

    return () => {
      if (debounceTimer) clearTimeout(debounceTimer)
      dispose()
    }
  }, [sketch_id, token])
}
