import React, { useMemo, useState } from 'react'
import {
  BadgeAlert,
  BadgeCheck,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Info,
  Loader2,
  Play,
  Settings,
  ShieldAlert,
  Sparkles,
  Wrench,
  Zap
} from 'lucide-react'
import type { Enricher } from '@/types'
import { groupEnrichersByVector, isActiveEnricher, type VectorGroup } from '@/lib/pivot-vectors'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { toolRequestService, type ToolRequestResponse } from '@/api/tool-request-service'
import {
  getEnabledSubTools,
  getSubToolConfig,
  saveEnabledSubTools,
  type SubToolCost
} from '@/lib/enricher-subtools'

interface PivotVectorListProps {
  enrichers: Enricher[]
  nodeType: string
  nodeLabel?: string
  sketchId?: string
  searchQuery: string
  mode: 'context-menu' | 'sheet'
  selectedEnricherNames?: Set<string>
  onToggleSelectEnricher?: (enricher: Enricher) => void
  onSelectAllEnrichers?: (enrichers: Enricher[], select: boolean) => void
  onSelectOrLaunch: (e: React.MouseEvent, enricher: Enricher) => void
  onRunPassiveVector?: (e: React.MouseEvent, enrichers: Enricher[]) => void
}

function subToolCostBadge(cost: SubToolCost) {
  if (cost === 'free') {
    return (
      <span className="text-[9px] px-1.5 py-0.2 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 shrink-0">
        Free
      </span>
    )
  }
  if (cost === 'credit') {
    return (
      <span className="text-[9px] px-1.5 py-0.2 rounded-full bg-amber-500/15 text-amber-400 border border-amber-500/30 shrink-0">
        API Credit
      </span>
    )
  }
  if (cost === 'paid') {
    return (
      <span className="text-[9px] px-1.5 py-0.2 rounded-full bg-rose-500/15 text-rose-400 border border-rose-500/30 shrink-0">
        Paid / LLM
      </span>
    )
  }
  return (
    <span className="text-[9px] px-1.5 py-0.2 rounded-full bg-muted text-muted-foreground shrink-0">
      Slow
    </span>
  )
}

export function PivotVectorList({
  enrichers,
  nodeType,
  nodeLabel,
  sketchId,
  searchQuery,
  mode,
  selectedEnricherNames,
  onToggleSelectEnricher,
  onSelectAllEnrichers,
  onSelectOrLaunch,
  onRunPassiveVector
}: PivotVectorListProps) {
  const isMultiSelect = !!onToggleSelectEnricher && !!selectedEnricherNames
  const isSearching = searchQuery.trim().length > 0

  const { familyLabel, groups } = useMemo(
    () => groupEnrichersByVector(enrichers, nodeType, { hideEmpty: isSearching }),
    [enrichers, nodeType, isSearching]
  )

  const [openVectors, setOpenVectors] = useState<Record<string, boolean>>(() => {
    const initial: Record<string, boolean> = {}
    for (const g of groups) {
      if (g.enrichers.length > 0 && g.vector.defaultExpanded) {
        initial[g.vector.id] = true
      }
    }
    return initial
  })

  const [gapLoading, setGapLoading] = useState<Record<string, boolean>>({})
  const [gapResults, setGapResults] = useState<Record<string, ToolRequestResponse>>({})
  const [gapErrors, setGapErrors] = useState<Record<string, string>>({})
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [expandedDescs, setExpandedDescs] = useState<Record<string, boolean>>({})
  const [openGearName, setOpenGearName] = useState<string | null>(null)
  const [subToolPrefs, setSubToolPrefs] = useState<Record<string, string[]>>({})

  const getSelectedSubs = (enrName: string): string[] => {
    if (subToolPrefs[enrName]) return subToolPrefs[enrName]
    return getEnabledSubTools(enrName)
  }

  const updateSubs = (enrName: string, next: string[]) => {
    saveEnabledSubTools(enrName, next)
    setSubToolPrefs((prev) => ({ ...prev, [enrName]: next }))
  }

  const toggleSubTool = (enrName: string, subId: string) => {
    const cur = new Set(getSelectedSubs(enrName))
    if (cur.has(subId)) cur.delete(subId)
    else cur.add(subId)
    updateSubs(enrName, Array.from(cur))
  }

  const applySubPreset = (enrName: string, preset: 'all' | 'none' | 'free') => {
    const cfg = getSubToolConfig(enrName)
    if (!cfg) return
    const next =
      preset === 'all'
        ? cfg.tools.map((t) => t.id)
        : preset === 'free'
          ? cfg.tools.filter((t) => t.cost === 'free').map((t) => t.id)
          : []
    updateSubs(enrName, next)
  }

  const toggleDesc = (e: React.MouseEvent, name: string) => {
    e.stopPropagation()
    setExpandedDescs((prev) => ({ ...prev, [name]: !prev[name] }))
  }

  const toggleVector = (e: React.MouseEvent, id: string) => {
    e.stopPropagation()
    setOpenVectors((prev) => ({ ...prev, [id]: !prev[id] }))
  }

  const handleRequestGapTool = async (e: React.MouseEvent, group: VectorGroup) => {
    e.stopPropagation()
    const vid = group.vector.id
    if (gapResults[vid]) {
      setOpenVectors((prev) => ({ ...prev, [vid]: !prev[vid] }))
      return
    }
    setGapLoading((prev) => ({ ...prev, [vid]: true }))
    setGapErrors((prev) => ({ ...prev, [vid]: '' }))
    setOpenVectors((prev) => ({ ...prev, [vid]: true }))
    try {
      const res = await toolRequestService.create({
        node_type: nodeType,
        node_label: nodeLabel,
        vector_id: vid,
        vector_label: group.vector.label,
        vector_code: group.vector.code,
        sketch_id: sketchId
      })
      setGapResults((prev) => ({ ...prev, [vid]: res }))
    } catch (err: any) {
      setGapErrors((prev) => ({
        ...prev,
        [vid]: err?.message || 'Could not reach /api/tool-requests'
      }))
    } finally {
      setGapLoading((prev) => ({ ...prev, [vid]: false }))
    }
  }

  const handleCopyBrief = (e: React.MouseEvent, reqId: string, brief: string) => {
    e.stopPropagation()
    navigator.clipboard?.writeText(brief).catch(() => {})
    setCopiedId(reqId)
    setTimeout(() => setCopiedId((cur) => (cur === reqId ? null : cur)), 1800)
  }

  return (
    <div className={mode === 'context-menu' ? 'p-1 space-y-1' : 'space-y-2'}>
      <div className="px-2 py-1 flex items-center justify-between text-[11px] text-muted-foreground">
        <span className="font-medium tracking-wide uppercase">{familyLabel}</span>
        <div className="flex items-center gap-1.5">
          {isMultiSelect && onSelectAllEnrichers && enrichers.length > 0 && (
            <>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation()
                  onSelectAllEnrichers(enrichers, true)
                }}
                className="text-[10px] px-1.5 py-0.5 rounded hover:bg-muted text-foreground/80 hover:text-foreground"
              >
                Select all
              </button>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation()
                  onSelectAllEnrichers(enrichers, false)
                }}
                className="text-[10px] px-1.5 py-0.5 rounded hover:bg-muted text-foreground/80 hover:text-foreground"
              >
                Clear
              </button>
            </>
          )}
          <span>{enrichers.length} tools</span>
        </div>
      </div>

      {groups.map((group: VectorGroup) => {
        const count = group.enrichers.length
        const isEmpty = count === 0
        const gapRes = gapResults[group.vector.id]
        const gapBusy = !!gapLoading[group.vector.id]
        const gapErr = gapErrors[group.vector.id]
        const isGapOpen = isEmpty && !!openVectors[group.vector.id] && (gapBusy || !!gapRes || !!gapErr)
        const isOpen = !isEmpty && (isSearching || !!openVectors[group.vector.id])
        const passiveRunnable = group.enrichers.filter(
          (enr) => !isActiveEnricher(enr) && !(enr.params_schema && enr.params_schema.length > 0)
        )

        return (
          <div
            key={group.vector.id}
            className={`rounded-md border transition-colors ${
              isEmpty
                ? isGapOpen
                  ? 'border-border/80 bg-muted/30'
                  : 'border-border/40 bg-muted/20 opacity-75 hover:opacity-100'
                : 'border-border/70 bg-background/40'
            }`}
          >
            {/* Vector Accordion Header */}
            <div
              role="button"
              tabIndex={0}
              onClick={(e) => {
                if (isEmpty) {
                  handleRequestGapTool(e, group)
                  return
                }
                toggleVector(e, group.vector.id)
              }}
              className="w-full flex items-center gap-1.5 px-2 py-1.5 text-left select-none cursor-pointer hover:bg-muted/60 rounded-md"
            >
              {isEmpty ? (
                isGapOpen ? (
                  <ChevronDown className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                ) : (
                  <ChevronRight className="h-3.5 w-3.5 text-muted-foreground/60 shrink-0" />
                )
              ) : isOpen ? (
                <ChevronDown className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
              )}

              {group.vector.code && (
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-muted text-muted-foreground shrink-0">
                  {group.vector.code}
                </span>
              )}

              <span
                className={`text-xs font-medium truncate flex-1 ${
                  isEmpty ? 'text-muted-foreground' : 'text-foreground'
                }`}
              >
                {group.vector.label}
              </span>

              {isEmpty ? (
                <Tooltip>
                  <TooltipTrigger asChild>
                    <button
                      type="button"
                      onClick={(e) => handleRequestGapTool(e, group)}
                      className="text-[10px] px-1.5 py-0.5 rounded bg-muted hover:bg-primary/20 text-foreground flex items-center gap-1 shrink-0 transition-colors"
                    >
                      {gapBusy ? (
                        <Loader2 className="h-2.5 w-2.5 animate-spin" />
                      ) : (
                        <Sparkles className="h-2.5 w-2.5" />
                      )}
                      {gapRes ? gapRes.request_id : 'Find / Request'}
                    </button>
                  </TooltipTrigger>
                  <TooltipContent side="left" className="max-w-xs text-xs">
                    <p className="font-medium mb-0.5">Tooling gap for {nodeType}</p>
                    <p className="text-muted-foreground">
                      Click to check Dockerfarm Arsenal & queue an AI tool build for this vector.
                    </p>
                  </TooltipContent>
                </Tooltip>
              ) : (
                <div className="flex items-center gap-1 shrink-0">
                  {onRunPassiveVector &&
                    group.vector.id !== 'machines' &&
                    passiveRunnable.length > 1 && (
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation()
                              onRunPassiveVector(e, passiveRunnable)
                            }}
                            className="text-[10px] px-1.5 py-0.5 rounded bg-muted hover:bg-primary/20 text-foreground flex items-center gap-0.5 transition-colors"
                          >
                            <Play className="h-2.5 w-2.5" />
                            All
                          </button>
                        </TooltipTrigger>
                        <TooltipContent side="top" className="text-xs">
                          Run all {passiveRunnable.length} passive tools in this vector
                        </TooltipContent>
                      </Tooltip>
                    )}
                  <span className="text-[10px] px-1.5 py-0.5 rounded bg-muted text-muted-foreground font-mono">
                    {count}
                  </span>
                </div>
              )}
            </div>

            {/* Inline Gap Finder / Tool Request Result */}
            {isGapOpen && (
              <div
                onClick={(e) => e.stopPropagation()}
                className="px-2.5 py-2 space-y-2 border-t border-border/50 text-xs"
              >
                {gapBusy ? (
                  <div className="flex items-center gap-1.5 text-muted-foreground py-1">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    <span>Checking Dockerfarm Arsenal & queueing tool request...</span>
                  </div>
                ) : gapErr ? (
                  <p className="text-destructive text-[11px]">{gapErr}</p>
                ) : gapRes ? (
                  <>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-medium text-emerald-400 flex items-center gap-1">
                        <Wrench className="h-3 w-3" />
                        Queued for Agent Team ({gapRes.request_id})
                      </span>
                      <button
                        type="button"
                        onClick={(e) => handleCopyBrief(e, gapRes.request_id, gapRes.agent_brief)}
                        className="text-[10px] px-1.5 py-0.5 rounded bg-muted hover:bg-primary/20 text-foreground flex items-center gap-1"
                      >
                        {copiedId === gapRes.request_id ? (
                          <>
                            <Check className="h-2.5 w-2.5 text-emerald-400" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-2.5 w-2.5" />
                            Copy Brief
                          </>
                        )}
                      </button>
                    </div>

                    {gapRes.arsenal_matches.length > 0 && (
                      <div className="space-y-1">
                        <p className="text-[10px] uppercase tracking-wide text-muted-foreground font-medium">
                          In Your Arsenal (Dockerfarm)
                        </p>
                        {gapRes.arsenal_matches.map((m, i) => (
                          <div key={i} className="rounded bg-background/60 px-2 py-1 border border-border/50">
                            <div className="font-medium text-[11px] text-foreground">
                              {m.tool}{' '}
                              <span className="text-[10px] text-muted-foreground font-normal">
                                · {m.where}
                              </span>
                            </div>
                            <p className="text-[11px] text-muted-foreground">{m.how}</p>
                          </div>
                        ))}
                      </div>
                    )}

                    {gapRes.suggested_sources.length > 0 && (
                      <div className="space-y-1">
                        <p className="text-[10px] uppercase tracking-wide text-muted-foreground font-medium">
                          Free / Kali Options to Wire
                        </p>
                        <div className="flex flex-wrap gap-1">
                          {gapRes.suggested_sources.map((s, i) => (
                            <span
                              key={i}
                              className="text-[10px] px-1.5 py-0.5 rounded bg-muted text-muted-foreground"
                            >
                              {s.name} ({s.type})
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </>
                ) : null}
              </div>
            )}

            {/* Expanded Enrichers */}
            {isOpen && (
              <div className="px-1 pb-1 pt-0.5 space-y-0.5 border-t border-border/50">
                {group.enrichers.map((enricher) => {
                  const active = isActiveEnricher(enricher)
                  const isSelected = isMultiSelect
                    ? selectedEnricherNames.has(enricher.name)
                    : false
                  const desc = enricher.description || ''
                  const isLongDesc = desc.length > 90
                  const isDescExpanded = !!expandedDescs[enricher.name]
                  const subCfg = getSubToolConfig(enricher.name)
                  const enabledSubs = subCfg ? getSelectedSubs(enricher.name) : []
                  const isGearOpen = !!subCfg && openGearName === enricher.name
                  return (
                    <div key={enricher.name} className="rounded-md">
                      <div
                        role="button"
                        tabIndex={0}
                        onClick={(e) => {
                          e.stopPropagation()
                          if (isMultiSelect) {
                            onToggleSelectEnricher(enricher)
                          } else {
                            onSelectOrLaunch(e, enricher)
                          }
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault()
                            if (isMultiSelect) {
                              onToggleSelectEnricher(enricher)
                            } else {
                              onSelectOrLaunch(e as unknown as React.MouseEvent, enricher)
                            }
                          }
                        }}
                        className={`w-full flex items-start gap-2 p-1.5 rounded-md text-left transition-colors cursor-pointer ${
                          isSelected
                            ? 'bg-primary/10 border border-primary/40'
                            : 'hover:bg-muted border border-transparent'
                        }`}
                      >
                        <div className="pt-0.5 shrink-0">
                          {isMultiSelect ? (
                            <input
                              type="checkbox"
                              checked={isSelected}
                              onChange={() => {}}
                              onClick={(e) => {
                                e.stopPropagation()
                                onToggleSelectEnricher(enricher)
                              }}
                              className="h-3.5 w-3.5 accent-primary cursor-pointer rounded"
                            />
                          ) : (
                            <Zap className="h-3.5 w-3.5 text-muted-foreground" />
                          )}
                        </div>

                        <div className="flex-1 min-w-0">
                          <div className="text-xs font-medium flex flex-wrap items-center gap-1">
                            {enricher.wobblyType ? (
                              <BadgeAlert className="h-3 w-3 text-orange-400 shrink-0" />
                            ) : (
                              <BadgeCheck className="h-3 w-3 text-green-400 shrink-0" />
                            )}
                            <span className="break-all">{enricher.name}</span>
                            {active ? (
                              <span className="text-[9px] px-1 py-0.2 rounded bg-amber-500/15 text-amber-400 border border-amber-500/30 flex items-center gap-0.5 shrink-0">
                                <ShieldAlert className="h-2.5 w-2.5" />
                                Active
                              </span>
                            ) : (
                              <span className="text-[9px] px-1 py-0.2 rounded bg-muted text-muted-foreground shrink-0">
                                Passive
                              </span>
                            )}
                          </div>
                          {desc && (
                            <div className="mt-0.5">
                              <p
                                className={`text-[11px] leading-snug text-muted-foreground whitespace-normal break-words ${
                                  isLongDesc && !isDescExpanded ? 'line-clamp-2' : ''
                                }`}
                              >
                                {desc}
                              </p>
                              {isLongDesc && (
                                <button
                                  type="button"
                                  onClick={(e) => toggleDesc(e, enricher.name)}
                                  className="text-[10px] font-medium text-primary/80 hover:text-primary hover:underline mt-0.5"
                                >
                                  {isDescExpanded ? 'Show less' : 'Read more'}
                                </button>
                              )}
                            </div>
                          )}
                        </div>

                        <div className="flex items-center gap-1 shrink-0">
                          {subCfg ? (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation()
                                setOpenGearName((cur) =>
                                  cur === enricher.name ? null : enricher.name
                                )
                              }}
                              title="Select which sub-tools run inside this enricher"
                              className={`text-[10px] px-1.5 py-0.5 rounded border flex items-center gap-1 transition-colors ${
                                isGearOpen
                                  ? 'bg-primary/15 border-primary/50 text-foreground'
                                  : 'bg-muted/80 border-border text-muted-foreground hover:text-foreground'
                              }`}
                            >
                              <Settings className="h-3 w-3" />
                              <span className="font-mono">
                                {enabledSubs.length}/{subCfg.tools.length}
                              </span>
                            </button>
                          ) : enricher.params_schema?.length ? (
                            <span title="Requires configuration" className="p-0.5 text-muted-foreground">
                              <Settings className="h-3 w-3" />
                            </span>
                          ) : null}

                          {desc && (
                            <Tooltip>
                              <TooltipTrigger asChild>
                                <span
                                  onClick={(e) => e.stopPropagation()}
                                  className="p-0.5 text-muted-foreground hover:text-foreground shrink-0"
                                >
                                  <Info className="h-3.5 w-3.5" />
                                </span>
                              </TooltipTrigger>
                              <TooltipContent side="left" className="max-w-xs text-xs whitespace-normal break-words">
                                {desc}
                              </TooltipContent>
                            </Tooltip>
                          )}
                        </div>
                      </div>

                      {/* Inline Dropdown: Sub-Tool & Credit Selector (hidden until gear is tapped) */}
                      {isGearOpen && subCfg && (
                        <div
                          onClick={(e) => e.stopPropagation()}
                          className="ml-6 mr-1 mb-1.5 mt-0.5 p-2 rounded-md border border-border bg-background/90 space-y-1.5"
                        >
                          <div className="flex items-center justify-between gap-1 pb-1 border-b border-border/60">
                            <span className="text-[11px] font-medium text-foreground">
                              Sub-tools ({enabledSubs.length}/{subCfg.tools.length})
                            </span>
                            <div className="flex items-center gap-1">
                              <button
                                type="button"
                                onClick={() => applySubPreset(enricher.name, 'all')}
                                className="text-[10px] px-1.5 py-0.5 rounded bg-muted hover:bg-muted/80 text-foreground"
                              >
                                Select all
                              </button>
                              <button
                                type="button"
                                onClick={() => applySubPreset(enricher.name, 'none')}
                                className="text-[10px] px-1.5 py-0.5 rounded bg-muted hover:bg-muted/80 text-foreground"
                              >
                                Unselect all
                              </button>
                              <button
                                type="button"
                                onClick={() => applySubPreset(enricher.name, 'free')}
                                className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-400 border border-emerald-500/30"
                              >
                                Free only
                              </button>
                            </div>
                          </div>

                          <div className="space-y-1 max-h-48 overflow-y-auto pr-0.5">
                            {subCfg.tools.map((tool) => {
                              const checked = enabledSubs.includes(tool.id)
                              return (
                                <label
                                  key={tool.id}
                                  className={`flex items-center gap-2 px-1.5 py-1 rounded cursor-pointer hover:bg-muted/60 text-[11px] ${
                                    checked ? 'text-foreground' : 'text-muted-foreground opacity-60'
                                  }`}
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={() => toggleSubTool(enricher.name, tool.id)}
                                    className="h-3.5 w-3.5 accent-primary cursor-pointer rounded shrink-0"
                                  />
                                  <span className="flex-1 truncate">{tool.label}</span>
                                  {subToolCostBadge(tool.cost)}
                                </label>
                              )
                            })}
                          </div>
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}
