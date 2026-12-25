import { memo, useCallback, useMemo, useState } from 'react'
import { useParams } from '@tanstack/react-router'
import { v4 as uuidv4 } from 'uuid'
import { Play, Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { cn } from '@/lib/utils'
import { sketchService } from '@/api/sketch-service'
import { useGraphStore } from '@/stores/graph-store'
import { useLaunchEnricher } from '@/hooks/use-launch-enricher'
import { usePermissions } from '@/hooks/use-can'
import { detectQuickTarget } from '@/lib/quick-recon'
import type { GraphNode } from '@/types/graph'

export const QuickReconInput = memo(function QuickReconInput({
  disabled = false
}: {
  disabled?: boolean
}) {
  const { id: sketchId } = useParams({ strict: false })
  const { canEdit } = usePermissions()
  const addNode = useGraphStore((s) => s.addNode)
  const replaceNode = useGraphStore((s) => s.replaceNode)
  const setCurrentNodeId = useGraphStore((s) => s.setCurrentNodeId)
  const { launchEnricher } = useLaunchEnricher()

  const [value, setValue] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)

  const detected = useMemo(() => detectQuickTarget(value), [value])

  const handleRun = useCallback(async () => {
    if (!sketchId || !canEdit || !detected || isSubmitting) return
    setIsSubmitting(true)
    try {
      const tempId = uuidv4()
      const draft: GraphNode = {
        id: tempId,
        nodeType: detected.nodeType,
        nodeLabel: detected.label,
        x: 0,
        y: 0,
        nodeSize: 4,
        nodeColor: null,
        nodeShape: 'circle',
        nodeFlag: null,
        nodeIcon: null,
        nodeImage: null,
        nodeProperties: detected.properties,
        nodeMetadata: {}
      }
      addNode(draft)
      const res = await sketchService.addNode(sketchId, JSON.stringify(draft))
      const created = res?.node
      if (!created?.id) {
        throw new Error('Node was not created')
      }
      replaceNode(tempId, created.id, created.nodeProperties)
      setCurrentNodeId(created.id)
      setValue('')
      await launchEnricher([created.id], detected.machine, sketchId)
    } catch (err) {
      toast.error(
        `Quick Recon failed: ${err instanceof Error ? err.message : 'Could not start recon'}`
      )
    } finally {
      setIsSubmitting(false)
    }
  }, [sketchId, canEdit, detected, isSubmitting, addNode, replaceNode, setCurrentNodeId, launchEnricher])

  if (!canEdit) return null

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void handleRun()
      }}
      className="flex items-center gap-1"
    >
      <div className="relative flex items-center">
        <Input
          value={value}
          onChange={(e) => setValue(e.target.value)}
          disabled={disabled || isSubmitting}
          placeholder="Quick recon: domain, URL, IP, email..."
          className="h-7 w-52 md:w-64 text-xs pr-16 shadow-none bg-background"
        />
        {detected && (
          <span className="pointer-events-none absolute right-2 text-[10px] font-medium text-muted-foreground bg-muted px-1.5 py-0.5 rounded">
            {detected.nodeType}
          </span>
        )}
      </div>
      <Button
        type="submit"
        size="sm"
        disabled={disabled || isSubmitting || !detected}
        className="h-7 px-2.5 text-xs gap-1 shadow-none"
      >
        {isSubmitting ? (
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
        ) : (
          <Play className="h-3 w-3" />
        )}
        Run
      </Button>
    </form>
  )
})

export const QuickTypeFilterPills = memo(function QuickTypeFilterPills() {
  const nodes = useGraphStore((s) => s.nodes)
  const filters = useGraphStore((s) => s.filters)
  const setFilters = useGraphStore((s) => s.setFilters)

  const counts = useMemo(() => {
    const map = new Map<string, number>()
    for (const n of nodes) {
      if (!n.nodeType) continue
      map.set(n.nodeType, (map.get(n.nodeType) || 0) + 1)
    }
    return Array.from(map.entries()).sort((a, b) => b[1] - a[1])
  }, [nodes])

  const checkedMap = useMemo(() => {
    const m = new Map<string, boolean>()
    for (const t of filters.types) {
      m.set(t.type, t.checked)
    }
    return m
  }, [filters.types])

  const allOn = useMemo(() => {
    if (filters.types.length === 0) return true
    return filters.types.every((t) => t.checked) || filters.types.every((t) => !t.checked)
  }, [filters.types])

  const buildUpdatedTypes = useCallback(
    (updater: (type: string, currentChecked: boolean) => boolean) => {
      const existingTypes = new Map(filters.types.map((t) => [t.type, t]))
      for (const [type] of counts) {
        if (!existingTypes.has(type)) {
          existingTypes.set(type, { type, checked: true })
        }
      }
      return Array.from(existingTypes.values()).map((t) => ({
        ...t,
        checked: updater(t.type, t.checked)
      }))
    },
    [filters.types, counts]
  )

  const handleToggleType = useCallback(
    (targetType: string) => {
      const nextTypes = buildUpdatedTypes((t, checked) => {
        if (allOn) {
          // Clicking a single pill when all are shown isolates that type
          return t === targetType
        }
        return t === targetType ? !checked : checked
      })
      setFilters({ ...filters, types: nextTypes })
    },
    [allOn, buildUpdatedTypes, filters, setFilters]
  )

  const handleShowAll = useCallback(() => {
    const nextTypes = buildUpdatedTypes(() => true)
    setFilters({ ...filters, types: nextTypes })
  }, [buildUpdatedTypes, filters, setFilters])

  if (counts.length === 0) return null

  return (
    <div className="absolute bottom-3 left-1/2 -translate-x-1/2 z-40 max-w-[70vw] flex items-center gap-1 overflow-x-auto rounded-lg border bg-card/95 backdrop-blur-xs p-1">
      {!allOn && (
        <Button
          variant="ghost"
          size="sm"
          onClick={handleShowAll}
          className="h-6 px-2 text-[11px] shrink-0"
        >
          Show all
        </Button>
      )}
      {counts.map(([type, count]) => {
        const isChecked = allOn ? true : (checkedMap.get(type) ?? true)
        const isAlert = type === 'finding' || type === 'cve' || type === 'breach'
        return (
          <button
            key={type}
            type="button"
            onClick={() => handleToggleType(type)}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium transition-colors shrink-0 cursor-pointer',
              isChecked
                ? 'bg-secondary text-secondary-foreground border-border hover:bg-accent'
                : 'bg-transparent text-muted-foreground border-transparent opacity-50 hover:opacity-80',
              isAlert && isChecked && 'border-destructive/40 text-destructive'
            )}
          >
            <span>{type}</span>
            <span className="text-[10px] opacity-70">{count}</span>
          </button>
        )
      })}
    </div>
  )
})
