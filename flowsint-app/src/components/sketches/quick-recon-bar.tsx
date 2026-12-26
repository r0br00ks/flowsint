import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useParams } from '@tanstack/react-router'
import { v4 as uuidv4 } from 'uuid'
import { Play, Square, Loader2, Search, X, ChevronUp, ChevronDown, ImagePlus } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { cn } from '@/lib/utils'
import { sketchService } from '@/api/sketch-service'
import { scanService } from '@/api/scan-service'
import { imageUploadService } from '@/api/image-upload-service'
import { useGraphStore } from '@/stores/graph-store'
import { useGraphControls } from '@/stores/graph-controls-store'
import { useLaunchEnricher } from '@/hooks/use-launch-enricher'
import { usePermissions } from '@/hooks/use-can'
import { detectQuickTarget, type QuickTargetFilter } from '@/lib/quick-recon'
import { buildSubToolParams } from '@/lib/enricher-subtools'
import type { GraphNode } from '@/types/graph'

const FILTER_OPTIONS: { value: QuickTargetFilter; label: string }[] = [
  { value: 'auto', label: 'Auto' },
  { value: 'organization', label: 'Org' },
  { value: 'individual', label: 'Person' },
  { value: 'domain', label: 'Domain' },
  { value: 'website', label: 'URL' },
  { value: 'image', label: 'Image' },
  { value: 'ip', label: 'IP' },
  { value: 'cryptowallet', label: 'Wallet' },
  { value: 'email', label: 'Email' },
  { value: 'username', label: 'User' },
  { value: 'phone', label: 'Phone' },
  { value: 'cve', label: 'CVE' },
  { value: 'asn', label: 'ASN' }
]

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
  const currentNode = useGraphStore((s) => s.getCurrentNode())
  const { launchEnricher } = useLaunchEnricher()

  const [value, setValue] = useState('')
  const [filter, setFilter] = useState<QuickTargetFilter>('auto')
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [isStopping, setIsStopping] = useState(false)
  const [isUploading, setIsUploading] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const detected = useMemo(() => detectQuickTarget(value, filter), [value, filter])

  const handlePhotoUpload = useCallback(
    async (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0]
      e.target.value = ''
      if (!file || !sketchId || !canEdit || isUploading) return
      setIsUploading(true)
      try {
        const uploaded = await imageUploadService.upload(file)
        const tempId = uuidv4()
        const draft: GraphNode = {
          id: tempId,
          nodeType: 'image',
          nodeLabel: uploaded.url,
          x: 0,
          y: 0,
          nodeSize: 4,
          nodeColor: null,
          nodeShape: 'circle',
          nodeFlag: null,
          nodeIcon: null,
          nodeImage: null,
          nodeProperties: {
            url: uploaded.url,
            title: uploaded.filename,
            sha256: uploaded.sha256,
            source: 'Uploaded photo'
          },
          nodeMetadata: {}
        }
        addNode(draft)
        const res = await sketchService.addNode(sketchId, JSON.stringify(draft))
        const created = res?.node
        if (!created?.id) throw new Error('Image node was not created')
        replaceNode(tempId, created.id, created.nodeProperties)

        // If a Person or other node is currently selected, link the photo to it automatically
        if (currentNode?.id && currentNode.id !== created.id) {
          sketchService
            .addEdge(
              sketchId,
              JSON.stringify({
                source: currentNode.id,
                target: created.id,
                label: 'HAS_PHOTO'
              })
            )
            .catch(() => {})
        }

        setCurrentNodeId(created.id)
        toast.success(`Photo "${uploaded.filename}" added — running free EXIF check`)
        await launchEnricher([created.id], 'machine_run_all_image', sketchId, {
          max_depth: '2',
          max_per_type: '8'
        })
      } catch (err) {
        toast.error(
          `Photo upload failed: ${err instanceof Error ? err.message : 'Could not upload photo'}`
        )
      } finally {
        setIsUploading(false)
      }
    },
    [sketchId, canEdit, isUploading, addNode, replaceNode, currentNode, setCurrentNodeId, launchEnricher]
  )

  const handleStop = useCallback(async () => {
    if (!sketchId || isStopping) return
    setIsStopping(true)
    try {
      await scanService.stopBySketchId(sketchId)
      toast.info('Stopping active recon — discovered nodes are kept.')
    } catch {
      toast.error('Could not stop active recon.')
    } finally {
      setIsStopping(false)
    }
  }, [sketchId, isStopping])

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
      const subParams = buildSubToolParams(detected.machine)
      await launchEnricher([created.id], detected.machine, sketchId, {
        ...subParams,
        max_depth: '2',
        max_per_type: '8'
      })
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
      className="flex items-center gap-1 flex-1 min-w-0 md:flex-initial"
    >
      <select
        value={filter}
        onChange={(e) => setFilter(e.target.value as QuickTargetFilter)}
        disabled={disabled || isSubmitting}
        title="Target type filter (Auto detects org, domain, URL, IP, wallet, email, CVE, ASN, phone)"
        className="h-8 md:h-7 rounded-md border border-input bg-background px-1.5 text-[11px] text-muted-foreground focus:outline-none focus:ring-1 focus:ring-ring shrink-0"
      >
        {FILTER_OPTIONS.map((opt) => (
          <option key={opt.value} value={opt.value}>
            {opt.label}
          </option>
        ))}
      </select>
      <div className="relative flex items-center flex-1 min-w-0 md:flex-initial">
        <Input
          value={value}
          onChange={(e) => setValue(e.target.value)}
          disabled={disabled || isSubmitting}
          placeholder="Paste anything: org, domain, wallet, IP, email..."
          className="h-8 md:h-7 w-full md:w-64 text-xs pr-2 md:pr-28 shadow-none bg-background"
        />
        {detected && (
          <span className="hidden md:inline-block pointer-events-none absolute right-1.5 whitespace-nowrap text-[10px] font-medium text-emerald-400 bg-emerald-500/10 border border-emerald-500/25 px-1.5 py-0.5 rounded">
            {detected.nodeType} · Free L2
          </span>
        )}
      </div>
      <input
        ref={fileInputRef}
        type="file"
        accept="image/*"
        className="hidden"
        onChange={(e) => void handlePhotoUpload(e)}
      />
      <Button
        type="button"
        variant="outline"
        size="icon"
        disabled={disabled || isUploading}
        onClick={() => fileInputRef.current?.click()}
        className="h-8 w-8 md:h-7 md:w-7 shadow-none shrink-0"
        title="Upload photo from phone/computer (EXIF + Gemini Visual OSINT)"
      >
        {isUploading ? (
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
        ) : (
          <ImagePlus className="h-3.5 w-3.5" />
        )}
      </Button>
      <Button
        type="submit"
        size="sm"
        disabled={disabled || isSubmitting || !detected}
        className="h-8 md:h-7 px-2.5 text-xs gap-1 shadow-none shrink-0"
      >
        {isSubmitting ? (
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
        ) : (
          <Play className="h-3 w-3" />
        )}
        Run
      </Button>
      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={() => void handleStop()}
        disabled={disabled || isStopping}
        className="h-8 md:h-7 px-2 text-xs gap-1 shadow-none text-destructive hover:text-destructive shrink-0"
        title="Stop running recon on this sketch"
      >
        {isStopping ? (
          <Loader2 className="h-3 w-3 animate-spin" />
        ) : (
          <Square className="h-3 w-3 fill-current" />
        )}
        Stop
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
    <div className="absolute bottom-14 left-2 right-2 md:bottom-3 md:left-1/2 md:right-auto md:-translate-x-1/2 z-40 md:max-w-[70vw] flex items-center gap-1 overflow-x-auto rounded-lg border bg-card/95 backdrop-blur-xs p-1">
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

export const QuickNodeSearch = memo(function QuickNodeSearch() {
  const nodes = useGraphStore((s) => s.nodes)
  const setCurrentNodeId = useGraphStore((s) => s.setCurrentNodeId)
  const setHighlightedNodes = useGraphStore((s) => s.setHighlightedNodes)
  const centerOnNode = useGraphControls((s) => s.centerOnNode)

  const [query, setQuery] = useState('')
  const [matchIdx, setMatchIdx] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return []
    return nodes.filter((n) => {
      if (n.nodeLabel?.toLowerCase().includes(q)) return true
      if (n.nodeType?.toLowerCase().includes(q)) return true
      if (n.nodeProperties) {
        for (const v of Object.values(n.nodeProperties)) {
          if (typeof v === 'string' && v.toLowerCase().includes(q)) return true
        }
      }
      return false
    })
  }, [nodes, query])

  const focusMatch = useCallback(
    (node: GraphNode | undefined) => {
      if (!node) return
      setCurrentNodeId(node.id)
      if (typeof node.x === 'number' && typeof node.y === 'number') {
        centerOnNode(node.x, node.y)
      }
    },
    [setCurrentNodeId, centerOnNode]
  )

  useEffect(() => {
    if (!query.trim()) {
      setHighlightedNodes([])
      setMatchIdx(0)
      return
    }
    setHighlightedNodes(matches.map((m) => m.id))
    const safeIdx = matches.length > 0 ? Math.min(matchIdx, matches.length - 1) : 0
    if (safeIdx !== matchIdx) setMatchIdx(safeIdx)
    if (matches[safeIdx]) {
      focusMatch(matches[safeIdx])
    }
  }, [query, matches, matchIdx, setHighlightedNodes, focusMatch])

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return
      const tag = (e.target as HTMLElement | null)?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || (e.target as HTMLElement | null)?.isContentEditable) {
        return
      }
      e.preventDefault()
      inputRef.current?.focus()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  const stepMatch = useCallback(
    (delta: number) => {
      if (matches.length === 0) return
      const next = (matchIdx + delta + matches.length) % matches.length
      setMatchIdx(next)
      focusMatch(matches[next])
    },
    [matches, matchIdx, focusMatch]
  )

  const handleClear = useCallback(() => {
    setQuery('')
    setMatchIdx(0)
    setHighlightedNodes([])
  }, [setHighlightedNodes])

  if (nodes.length === 0) return null

  return (
    <div className="absolute top-14 left-2 md:top-3 md:left-3 z-40 flex items-center gap-1 rounded-lg border bg-card/95 backdrop-blur-xs px-2 py-1">
      <Search className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
      <Input
        ref={inputRef}
        value={query}
        onChange={(e) => {
          setQuery(e.target.value)
          setMatchIdx(0)
        }}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault()
            stepMatch(e.shiftKey ? -1 : 1)
          } else if (e.key === 'Escape') {
            handleClear()
            inputRef.current?.blur()
          }
        }}
        placeholder="Search nodes..."
        className="h-6 w-36 md:w-44 border-0 bg-transparent px-1 text-xs shadow-none focus-visible:ring-0"
      />
      {!query ? (
        <kbd className="rounded bg-muted px-1.5 py-0.5 text-[10px] font-mono text-muted-foreground">
          /
        </kbd>
      ) : (
        <div className="flex items-center gap-0.5">
          <span className="text-[10px] text-muted-foreground tabular-nums px-1">
            {matches.length > 0 ? `${matchIdx + 1}/${matches.length}` : '0'}
          </span>
          {matches.length > 1 && (
            <>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="h-5 w-5"
                onClick={() => stepMatch(-1)}
              >
                <ChevronUp className="h-3 w-3" />
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="h-5 w-5"
                onClick={() => stepMatch(1)}
              >
                <ChevronDown className="h-3 w-3" />
              </Button>
            </>
          )}
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="h-5 w-5"
            onClick={handleClear}
          >
            <X className="h-3 w-3" />
          </Button>
        </div>
      )}
    </div>
  )
})
