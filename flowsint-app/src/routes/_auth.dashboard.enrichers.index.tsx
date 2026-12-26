import { createFileRoute, redirect, useNavigate } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { useMemo, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  PlusIcon,
  FileCode2,
  Clock,
  FileX,
  Upload,
  Search,
  Layers,
  ShieldAlert,
  ShieldCheck,
  ArrowRight
} from 'lucide-react'
import { toast } from 'sonner'
import { SkeletonList } from '@/components/shared/skeleton-list'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { formatDistanceToNow } from 'date-fns'
import { Badge } from '@/components/ui/badge'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import ErrorState from '@/components/shared/error-state'
import { PageLayout } from '@/components/layout/page-layout'
import { templateService, type Template } from '@/api/template-service'
import { enricherService } from '@/api/enricher-service'
import { CONFIG } from '@/config'
import type { Enricher } from '@/types/enricher'
import {
  classifyEnricherVector,
  FAMILY_LABELS,
  getEntityFamily,
  isActiveEnricher,
  VECTORS_BY_FAMILY,
  type EntityFamily
} from '@/lib/pivot-vectors'

export const Route = createFileRoute('/_auth/dashboard/enrichers/')({
  beforeLoad: async () => {
    if (!CONFIG.ENRICHER_TEMPLATES_FEATURE_FLAG) {
      throw redirect({
        to: '/'
      })
    }
  },
  component: TemplatesPage
})

const FAMILY_ORDER: EntityFamily[] = ['infra', 'identity', 'corporate', 'finding', 'media', 'crypto']

function isPaidOrKeyed(enricher: Enricher): boolean {
  const n = (enricher.name || '').toLowerCase()
  if (
    n.includes('_llm') ||
    n.includes('_gemini') ||
    n.includes('_shodan') ||
    n.includes('dehashed') ||
    n.includes('_reverse_search') ||
    n.includes('whois_history')
  ) {
    return true
  }
  return (enricher.params_schema || []).some((p) => p?.type === 'vaultSecret' && p?.required)
}

function TemplatesPage() {
  const navigate = useNavigate()
  const fileInputRef = useRef<HTMLInputElement>(null)
  const [searchQuery, setSearchQuery] = useState('')
  const [selectedFamily, setSelectedFamily] = useState<'all' | EntityFamily>('all')

  const {
    data: templates,
    isLoading: templatesLoading,
    error: templatesError,
    refetch: refetchTemplates
  } = useQuery<Template[]>({
    queryKey: ['template', 'enrichers'],
    queryFn: () => templateService.getAll()
  })

  const {
    data: enrichers,
    isLoading: enrichersLoading,
    error: enrichersError,
    refetch: refetchEnrichers
  } = useQuery<Enricher[]>({
    queryKey: ['enrichers', 'catalog'],
    queryFn: () => enricherService.get()
  })

  const handleImportFile = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    if (!file) return

    if (!file.name.endsWith('.yaml') && !file.name.endsWith('.yml')) {
      toast.error('Only YAML files (.yaml, .yml) are supported')
      if (fileInputRef.current) fileInputRef.current.value = ''
      return
    }

    const reader = new FileReader()
    reader.onload = (e) => {
      const content = e.target?.result as string
      navigate({
        to: '/dashboard/enrichers/new' as string,
        state: { importedContent: content }
      })
    }
    reader.onerror = () => {
      toast.error('Failed to read file')
    }
    reader.readAsText(file)

    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  const normalizedQuery = searchQuery.trim().toLowerCase()

  const filteredTemplates = useMemo(() => {
    const list = templates || []
    if (!normalizedQuery) return list
    return list.filter((t) =>
      `${t.name} ${t.description || ''} ${t.category || ''}`.toLowerCase().includes(normalizedQuery)
    )
  }, [templates, normalizedQuery])

  const groupedEnrichers = useMemo(() => {
    const list = enrichers || []
    const byFamily: Record<
      EntityFamily,
      {
        total: number
        vectors: { id: string; code?: string; label: string; description: string; items: Enricher[] }[]
      }
    > = {
      infra: { total: 0, vectors: [] },
      identity: { total: 0, vectors: [] },
      corporate: { total: 0, vectors: [] },
      finding: { total: 0, vectors: [] },
      media: { total: 0, vectors: [] },
      crypto: { total: 0, vectors: [] }
    }

    const bucketMap: Record<EntityFamily, Map<string, Enricher[]>> = {
      infra: new Map(),
      identity: new Map(),
      corporate: new Map(),
      finding: new Map(),
      media: new Map(),
      crypto: new Map()
    }

    for (const enr of list) {
      const hay = `${enr.name} ${enr.description || ''} ${enr.category || ''} ${enr.inputs?.type || ''} ${enr.outputs?.type || ''}`.toLowerCase()
      if (normalizedQuery && !hay.includes(normalizedQuery)) continue

      const inputType = enr.inputs?.type || enr.category || ''
      const family = getEntityFamily(inputType)
      const vecId = classifyEnricherVector(enr, family)
      const map = bucketMap[family]
      const arr = map.get(vecId) || []
      arr.push(enr)
      map.set(vecId, arr)
      byFamily[family].total += 1
    }

    for (const fam of FAMILY_ORDER) {
      const defs = VECTORS_BY_FAMILY[fam]
      const map = bucketMap[fam]
      for (const def of defs) {
        const items = (map.get(def.id) || []).sort((a, b) => a.name.localeCompare(b.name))
        if (items.length > 0) {
          byFamily[fam].vectors.push({
            id: def.id,
            code: def.code,
            label: def.label,
            description: def.description,
            items
          })
        }
      }
    }

    return byFamily
  }, [enrichers, normalizedQuery])

  const totalMatchingEnrichers = useMemo(
    () => FAMILY_ORDER.reduce((sum, f) => sum + groupedEnrichers[f].total, 0),
    [groupedEnrichers]
  )

  const templateCategories = useMemo(() => {
    const cats = filteredTemplates.reduce((acc: string[], template) => {
      if (template.category && !acc.includes(template.category)) {
        acc.push(template.category)
      }
      return acc
    }, [])
    return ['All', ...cats]
  }, [filteredTemplates])

  const visibleFamilies =
    selectedFamily === 'all'
      ? FAMILY_ORDER.filter((f) => groupedEnrichers[f].total > 0)
      : [selectedFamily].filter((f) => groupedEnrichers[f].total > 0)

  const isLoading = templatesLoading && enrichersLoading
  const error = templatesError && enrichersError ? templatesError : null

  return (
    <PageLayout
      title="Enrichers & Plugins"
      description="Browse all built-in enrichers grouped by purpose, or build custom YAML API plugins."
      isLoading={isLoading}
      loadingComponent={
        <div className="p-2">
          <SkeletonList rowCount={6} mode="card" />
        </div>
      }
      error={error}
      errorComponent={
        <ErrorState
          title="Couldn't load enrichers"
          description="Something went wrong while fetching data. Please try again."
          error={error}
          onRetry={() => {
            refetchTemplates()
            refetchEnrichers()
          }}
        />
      }
      actions={
        <div className="flex items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".yaml,.yml"
            onChange={handleImportFile}
            className="hidden"
          />
          <Button size="sm" variant="outline" onClick={() => fileInputRef.current?.click()}>
            <Upload className="w-4 h-4 mr-2" />
            Import YAML
          </Button>
          <Button size="sm" onClick={() => navigate({ to: '/dashboard/enrichers/new' as string })}>
            <PlusIcon className="w-4 h-4 mr-2" />
            New plugin
          </Button>
        </div>
      }
    >
      <div className="space-y-5" style={{ containerType: 'inline-size' }}>
        {/* Search bar */}
        <div className="relative max-w-md">
          <Search className="w-4 h-4 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2" />
          <Input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder={`Search ${enrichers?.length ?? 0} built-in enrichers & custom plugins...`}
            className="pl-9 h-9"
          />
        </div>

        <Tabs defaultValue="builtin" className="space-y-5">
          <TabsList className="h-auto p-1 bg-muted/50">
            <TabsTrigger value="builtin" className="gap-1.5 data-[state=active]:bg-background">
              <Layers className="w-3.5 h-3.5" />
              Built-in Enrichers
              <Badge variant="secondary" className="ml-1 text-[10px] px-1.5 py-0">
                {totalMatchingEnrichers}
              </Badge>
            </TabsTrigger>
            <TabsTrigger value="custom" className="gap-1.5 data-[state=active]:bg-background">
              <FileCode2 className="w-3.5 h-3.5" />
              Custom YAML Plugins
              <Badge variant="secondary" className="ml-1 text-[10px] px-1.5 py-0">
                {filteredTemplates.length}
              </Badge>
            </TabsTrigger>
          </TabsList>

          {/* TAB 1: Built-in Enrichers grouped by Purpose / Vector */}
          <TabsContent value="builtin" className="mt-0 space-y-6">
            {/* Family filter pills */}
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant={selectedFamily === 'all' ? 'default' : 'outline'}
                className="h-7 text-xs"
                onClick={() => setSelectedFamily('all')}
              >
                All ({totalMatchingEnrichers})
              </Button>
              {FAMILY_ORDER.map((fam) => {
                const count = groupedEnrichers[fam].total
                if (count === 0) return null
                return (
                  <Button
                    key={fam}
                    size="sm"
                    variant={selectedFamily === fam ? 'default' : 'outline'}
                    className="h-7 text-xs"
                    onClick={() => setSelectedFamily(fam)}
                  >
                    {FAMILY_LABELS[fam]} ({count})
                  </Button>
                )
              })}
            </div>

            {visibleFamilies.length === 0 ? (
              <div className="text-center py-12 text-muted-foreground text-sm">
                No enrichers match &ldquo;{searchQuery}&rdquo;.
              </div>
            ) : (
              <div className="space-y-8">
                {visibleFamilies.map((fam) => {
                  const group = groupedEnrichers[fam]
                  return (
                    <section key={fam} className="space-y-4">
                      <div className="flex items-center justify-between border-b pb-2">
                        <h2 className="text-base font-semibold tracking-tight">
                          {FAMILY_LABELS[fam]}
                        </h2>
                        <Badge variant="outline" className="text-xs">
                          {group.total} tool{group.total !== 1 ? 's' : ''}
                        </Badge>
                      </div>

                      <div className="space-y-5">
                        {group.vectors.map((vec) => (
                          <div key={vec.id} className="space-y-2.5">
                            <div className="flex flex-wrap items-center gap-2">
                              {vec.code && (
                                <Badge variant="secondary" className="text-[10px] font-mono">
                                  {vec.code}
                                </Badge>
                              )}
                              <h3 className="text-sm font-medium">{vec.label}</h3>
                              <span className="text-xs text-muted-foreground">
                                — {vec.description}
                              </span>
                            </div>

                            <div className="grid grid-cols-1 cq-sm:grid-cols-2 cq-md:grid-cols-3 cq-lg:grid-cols-4 gap-3">
                              {vec.items.map((enr) => {
                                const active = isActiveEnricher(enr)
                                const paid = isPaidOrKeyed(enr)
                                return (
                                  <Card
                                    key={enr.name}
                                    className="bg-card/60 hover:border-primary/40 transition-colors"
                                  >
                                    <CardHeader className="p-3.5 pb-1.5">
                                      <div className="flex items-start justify-between gap-2">
                                        <CardTitle className="text-xs font-mono font-semibold break-all leading-snug">
                                          {enr.name}
                                        </CardTitle>
                                        <div className="flex items-center gap-1 shrink-0">
                                          {active ? (
                                            <Badge
                                              variant="outline"
                                              className="text-[10px] px-1.5 py-0 border-amber-500/40 text-amber-500 gap-0.5"
                                            >
                                              <ShieldAlert className="w-2.5 h-2.5" />
                                              Active
                                            </Badge>
                                          ) : (
                                            <Badge
                                              variant="outline"
                                              className="text-[10px] px-1.5 py-0 border-emerald-500/40 text-emerald-500 gap-0.5"
                                            >
                                              <ShieldCheck className="w-2.5 h-2.5" />
                                              Passive
                                            </Badge>
                                          )}
                                          {paid && (
                                            <Badge
                                              variant="outline"
                                              className="text-[10px] px-1.5 py-0 border-blue-500/40 text-blue-400"
                                            >
                                              Key / AI
                                            </Badge>
                                          )}
                                        </div>
                                      </div>
                                    </CardHeader>
                                    <CardContent className="p-3.5 pt-1 space-y-2">
                                      <p className="text-xs text-muted-foreground leading-relaxed whitespace-normal break-words">
                                        {enr.description || 'No description provided.'}
                                      </p>
                                      <div className="flex items-center gap-1 text-[11px] text-muted-foreground pt-1">
                                        <Badge variant="secondary" className="text-[10px] px-1.5 py-0">
                                          {enr.inputs?.type || enr.category}
                                        </Badge>
                                        <ArrowRight className="w-3 h-3 opacity-60" />
                                        <Badge variant="outline" className="text-[10px] px-1.5 py-0">
                                          {enr.outputs?.type || 'Entity'}
                                        </Badge>
                                      </div>
                                    </CardContent>
                                  </Card>
                                )
                              })}
                            </div>
                          </div>
                        ))}
                      </div>
                    </section>
                  )
                })}
              </div>
            )}
          </TabsContent>

          {/* TAB 2: Custom YAML Plugins */}
          <TabsContent value="custom" className="mt-0">
            {!filteredTemplates.length ? (
              <div className="flex flex-col items-center justify-center py-12 text-center">
                <div className="rounded-full bg-muted/50 p-4 mb-4">
                  <FileX className="w-8 h-8 text-muted-foreground" />
                </div>
                <h3 className="text-xl font-semibold mb-2">No custom YAML plugins yet</h3>
                <p className="text-muted-foreground mb-6 max-w-md">
                  Add any HTTP/JSON/XML API right from the UI using our 1-click Starters or AI
                  Assistant — zero rebuilds needed.
                </p>
                <Button onClick={() => navigate({ to: '/dashboard/enrichers/new' as string })}>
                  <PlusIcon className="w-4 h-4 mr-2" />
                  Create your first plugin
                </Button>
              </div>
            ) : (
              <Tabs defaultValue="All" className="space-y-6">
                <TabsList className="w-full justify-start h-auto p-1 bg-muted/50 overflow-x-auto hide-scrollbar">
                  {templateCategories.map((category) => (
                    <TabsTrigger
                      key={category}
                      value={category}
                      className="data-[state=active]:bg-background"
                    >
                      {category}
                    </TabsTrigger>
                  ))}
                </TabsList>

                {templateCategories.map((category) => (
                  <TabsContent key={category} value={category} className="mt-0">
                    <div className="grid grid-cols-1 cq-sm:grid-cols-2 cq-md:grid-cols-3 cq-lg:grid-cols-4 cq-xl:grid-cols-5 gap-6">
                      {filteredTemplates
                        .filter((template) =>
                          category === 'All' ? true : template.category === category
                        )
                        .map((template) => (
                          <Card
                            key={template.id}
                            className="group hover:border-primary/50 hover:shadow-md transition-all cursor-pointer"
                            onClick={() => navigate({ to: `/dashboard/enrichers/${template.id}` })}
                          >
                            <CardHeader className="pb-2">
                              <div className="flex items-start justify-between">
                                <CardTitle className="text-lg font-medium group-hover:text-primary transition-colors">
                                  {template.name || '(Unnamed template)'}
                                </CardTitle>
                                <Badge variant="outline">
                                  <FileCode2 className="w-4 h-4 text-muted-foreground" />v
                                  {template.version}
                                </Badge>
                              </div>
                              <CardDescription className="line-clamp-2 mt-1">
                                {template.description}
                              </CardDescription>
                            </CardHeader>
                            <CardContent>
                              <div className="flex items-center justify-between">
                                <div className="flex items-center text-sm text-muted-foreground">
                                  <Clock className="w-4 h-4 mr-1" />
                                  {formatDistanceToNow(
                                    new Date(template.updated_at || template.created_at),
                                    { addSuffix: true }
                                  )}
                                </div>
                                <Badge variant="secondary">{template.category}</Badge>
                              </div>
                            </CardContent>
                          </Card>
                        ))}
                    </div>
                  </TabsContent>
                ))}
              </Tabs>
            )}
          </TabsContent>
        </Tabs>
      </div>
    </PageLayout>
  )
}
