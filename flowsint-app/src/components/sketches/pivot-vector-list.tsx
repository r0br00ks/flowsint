import React, { useMemo, useState } from 'react'
import {
  BadgeAlert,
  BadgeCheck,
  ChevronDown,
  ChevronRight,
  Info,
  Play,
  Settings,
  ShieldAlert,
  Sparkles,
  Zap
} from 'lucide-react'
import type { Enricher } from '@/types'
import { groupEnrichersByVector, isActiveEnricher, type VectorGroup } from '@/lib/pivot-vectors'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { RadioGroupItem } from '@/components/ui/radio-group'

interface PivotVectorListProps {
  enrichers: Enricher[]
  nodeType: string
  searchQuery: string
  mode: 'context-menu' | 'sheet'
  selectedEnricherName?: string
  onSelectOrLaunch: (e: React.MouseEvent, enricher: Enricher) => void
  onRunPassiveVector?: (e: React.MouseEvent, enrichers: Enricher[]) => void
}

export function PivotVectorList({
  enrichers,
  nodeType,
  searchQuery,
  mode,
  selectedEnricherName,
  onSelectOrLaunch,
  onRunPassiveVector
}: PivotVectorListProps) {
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

  const toggleVector = (e: React.MouseEvent, id: string) => {
    e.stopPropagation()
    setOpenVectors((prev) => ({ ...prev, [id]: !prev[id] }))
  }

  return (
    <div className={mode === 'context-menu' ? 'p-1 space-y-1' : 'space-y-2'}>
      <div className="px-2 py-1 flex items-center justify-between text-[11px] text-muted-foreground">
        <span className="font-medium tracking-wide uppercase">{familyLabel}</span>
        <span>{enrichers.length} tools</span>
      </div>

      {groups.map((group: VectorGroup) => {
        const count = group.enrichers.length
        const isEmpty = count === 0
        const isOpen = !isEmpty && (isSearching || !!openVectors[group.vector.id])
        const passiveRunnable = group.enrichers.filter(
          (enr) => !isActiveEnricher(enr) && !(enr.params_schema && enr.params_schema.length > 0)
        )

        return (
          <div
            key={group.vector.id}
            className={`rounded-md border transition-colors ${
              isEmpty
                ? 'border-border/40 bg-muted/20 opacity-55'
                : 'border-border/70 bg-background/40'
            }`}
          >
            {/* Vector Accordion Header */}
            <div
              role="button"
              tabIndex={isEmpty ? -1 : 0}
              onClick={(e) => {
                if (isEmpty) {
                  e.stopPropagation()
                  return
                }
                toggleVector(e, group.vector.id)
              }}
              className={`w-full flex items-center gap-1.5 px-2 py-1.5 text-left select-none ${
                isEmpty ? 'cursor-default' : 'cursor-pointer hover:bg-muted/60 rounded-md'
              }`}
            >
              {isEmpty ? (
                <ChevronRight className="h-3.5 w-3.5 text-muted-foreground/50 shrink-0" />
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
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-muted/70 text-muted-foreground flex items-center gap-1 shrink-0">
                      <Sparkles className="h-2.5 w-2.5" />
                      No tools
                    </span>
                  </TooltipTrigger>
                  <TooltipContent side="left" className="max-w-xs text-xs">
                    <p className="font-medium mb-0.5">Tooling gap for {nodeType}</p>
                    <p className="text-muted-foreground">{group.vector.description}</p>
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

            {/* Expanded Enrichers */}
            {isOpen && (
              <div className="px-1 pb-1 pt-0.5 space-y-0.5 border-t border-border/50">
                {group.enrichers.map((enricher) => {
                  const active = isActiveEnricher(enricher)
                  const isSelected = selectedEnricherName === enricher.name
                  return (
                    <button
                      key={enricher.name}
                      type="button"
                      onClick={(e) => onSelectOrLaunch(e, enricher)}
                      className={`w-full flex items-center gap-2 p-1.5 rounded-md text-left transition-colors ${
                        isSelected
                          ? 'bg-primary/10 border border-primary/50'
                          : 'hover:bg-muted'
                      }`}
                    >
                      {mode === 'sheet' ? (
                        <RadioGroupItem value={enricher.name} id={enricher.name} />
                      ) : (
                        <Zap className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                      )}

                      <div className="flex-1 min-w-0">
                        <div className="text-xs font-medium flex items-center gap-1 truncate">
                          {enricher.wobblyType ? (
                            <BadgeAlert className="h-3 w-3 text-orange-400 shrink-0" />
                          ) : (
                            <BadgeCheck className="h-3 w-3 text-green-400 shrink-0" />
                          )}
                          <span className="truncate">{enricher.name}</span>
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
                          {enricher.params_schema?.length ? (
                            <span title="Requires configuration">
                              <Settings className="h-3 w-3 text-muted-foreground shrink-0" />
                            </span>
                          ) : null}
                        </div>
                        {enricher.description && (
                          <p className="text-[11px] text-muted-foreground truncate mt-0.5">
                            {enricher.description}
                          </p>
                        )}
                      </div>

                      {enricher.description && (
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <span
                              onClick={(e) => e.stopPropagation()}
                              className="p-0.5 text-muted-foreground hover:text-foreground shrink-0"
                            >
                              <Info className="h-3.5 w-3.5" />
                            </span>
                          </TooltipTrigger>
                          <TooltipContent side="left" className="max-w-xs text-xs">
                            {enricher.description}
                          </TooltipContent>
                        </Tooltip>
                      )}
                    </button>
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
