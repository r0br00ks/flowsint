import { GraphNode, NodeShape } from '@/types'
import type { GraphForceSettings } from '@/stores/graph-settings-store'
import { CONSTANTS, GRAPH_COLORS } from '../utils/constants'
import {
  getCachedImage,
  getCachedFlagImage,
  getCachedIconByName,
  getCachedExternalImage
} from '../utils/image-cache'
import { truncateText, calculateNodeSize } from '../utils/utils'
import { RenderContext, isInViewport, getDimmedColor } from '../utils/render-context'
import {
  getEffectiveNodeTypeKey,
  getGroupCardMetadata,
  isGroupCardNode,
  resolveNodeVisualSpec
} from '../utils/maltego-visuals'

type NodeVisual = {
  image: HTMLImageElement
  isExternal: boolean
} | null

const FLAG_COLORS: Record<string, { stroke: string; fill: string }> = {
  red: { stroke: '#f87171', fill: '#fecaca' },
  orange: { stroke: '#fb923c', fill: '#fed7aa' },
  blue: { stroke: '#60a5fa', fill: '#bfdbfe' },
  green: { stroke: '#4ade80', fill: '#bbf7d0' },
  yellow: { stroke: '#facc15', fill: '#fef08a' }
}

const FINDING_SEVERITY_COLORS: Record<string, string> = {
  critical: '#dc2626',
  high: '#ef4444',
  medium: '#f97316',
  low: '#eab308',
  info: '#71717a'
}

const getDisplayLabel = (node: GraphNode): string => {
  if (node.nodeType === 'finding') {
    const title = node.nodeProperties?.title
    if (typeof title === 'string' && title.trim()) {
      return title.trim()
    }
  }
  return node.nodeLabel || node.id
}

const getEffectiveNodeColor = (node: GraphNode): string | null | undefined => {
  if (node.nodeType === 'finding') {
    const sev = String(node.nodeProperties?.severity || '').toLowerCase()
    if (sev && FINDING_SEVERITY_COLORS[sev]) {
      return FINDING_SEVERITY_COLORS[sev]
    }
  }
  const spec = resolveNodeVisualSpec(node)
  if (node.nodeProperties?.finding_type || node.nodeProperties?.device_type) {
    return spec.color
  }
  return node.nodeColor || spec.color
}

const isHighSeverityAlert = (node: GraphNode): boolean => {
  if (node.nodeType === 'cve') return true
  if (node.nodeType === 'finding') {
    const sev = String(node.nodeProperties?.severity || '').toLowerCase()
    return sev === 'critical' || sev === 'high'
  }
  return false
}

// --- Shape path helpers ---

const drawCirclePath = (ctx: CanvasRenderingContext2D, x: number, y: number, size: number) => {
  ctx.arc(x, y, size, 0, 2 * Math.PI)
}

const drawSquarePath = (ctx: CanvasRenderingContext2D, x: number, y: number, size: number) => {
  ctx.rect(x - size, y - size, size * 2, size * 2)
}

// Pre-computed hexagon angles (flat-top)
const HEX_COS = Array.from({ length: 6 }, (_, i) => Math.cos((Math.PI / 3) * i - Math.PI / 6))
const HEX_SIN = Array.from({ length: 6 }, (_, i) => Math.sin((Math.PI / 3) * i - Math.PI / 6))

const drawHexagonPath = (ctx: CanvasRenderingContext2D, x: number, y: number, size: number) => {
  ctx.moveTo(x + size * HEX_COS[0], y + size * HEX_SIN[0])
  for (let i = 1; i < 6; i++) {
    ctx.lineTo(x + size * HEX_COS[i], y + size * HEX_SIN[i])
  }
  ctx.closePath()
}

const SQRT3 = Math.sqrt(3)

const drawTrianglePath = (ctx: CanvasRenderingContext2D, x: number, y: number, size: number) => {
  const height = size * SQRT3
  const topY = y - height / 2
  const bottomY = y + height / 2
  ctx.moveTo(x, topY)
  ctx.lineTo(x + size, bottomY)
  ctx.lineTo(x - size, bottomY)
  ctx.closePath()
}

const drawNodePath = (
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  size: number,
  shape: NodeShape
) => {
  ctx.beginPath()
  switch (shape) {
    case 'square':
      drawSquarePath(ctx, x, y, size)
      break
    case 'hexagon':
      drawHexagonPath(ctx, x, y, size)
      break
    case 'triangle':
      drawTrianglePath(ctx, x, y, size)
      break
    case 'circle':
    default:
      drawCirclePath(ctx, x, y, size)
      break
  }
}

// --- Clipped image drawing ---

const drawClippedImage = (
  ctx: CanvasRenderingContext2D,
  img: HTMLImageElement,
  x: number,
  y: number,
  size: number,
  shape: NodeShape
) => {
  const diameter = size * 2
  const imgAspect = img.naturalWidth / img.naturalHeight

  let drawWidth: number, drawHeight: number
  if (imgAspect > 1) {
    drawHeight = diameter
    drawWidth = diameter * imgAspect
  } else {
    drawWidth = diameter
    drawHeight = diameter / imgAspect
  }

  ctx.save()
  drawNodePath(ctx, x, y, size, shape)
  ctx.clip()
  ctx.drawImage(img, x - drawWidth / 2, y - drawHeight / 2, drawWidth, drawHeight)
  ctx.restore()
}

// --- Node visual resolution ---

const getNodeVisual = (node: GraphNode, iconColor: string): NodeVisual => {
  if (node.nodeImage) {
    const img = getCachedExternalImage(node.nodeImage)
    if (img?.complete) return { image: img, isExternal: true }
  }

  if (node.nodeIcon) {
    const img = getCachedIconByName(node.nodeIcon, iconColor)
    if (img?.complete) return { image: img, isExternal: false }
  }

  if (node.nodeType) {
    const effectiveType = getEffectiveNodeTypeKey(node)
    const img = getCachedImage(effectiveType, iconColor)
    if (img?.complete) return { image: img, isExternal: false }
    const fallbackImg = getCachedImage(node.nodeType, iconColor)
    if (fallbackImg?.complete) return { image: fallbackImg, isExternal: false }
  }

  return null
}

// --- Flag drawing (single shared helper) ---

const drawFlag = (ctx: CanvasRenderingContext2D, node: GraphNode, size: number) => {
  const flagColor = FLAG_COLORS[node.nodeFlag!]
  if (!flagColor) return

  const cachedFlag = getCachedFlagImage(flagColor.stroke, flagColor.fill)
  if (!cachedFlag?.complete) return

  const flagSize = size * 0.8
  const flagX = node.x + 0.8 + size * 0.5 - flagSize / 2
  const flagY = node.y - 1.4 - size * 0.5 - flagSize / 2

  const prevAlpha = ctx.globalAlpha
  ctx.globalAlpha = 1
  ctx.drawImage(cachedFlag, flagX, flagY, flagSize, flagSize)
  ctx.globalAlpha = prevAlpha
}

// --- Shared node shape drawing (fill + stroke in one path) ---

const drawNodeShape = (
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  size: number,
  shape: NodeShape,
  nodeColor: string,
  isOutlined: boolean,
  rc: RenderContext
) => {
  drawNodePath(ctx, x, y, size, shape)

  if (isOutlined) {
    ctx.fillStyle = rc.themeBgFill
    ctx.fill()
    ctx.strokeStyle = nodeColor
    ctx.lineWidth = Math.max(2, size * 0.02) / rc.globalScale
    ctx.stroke()
  } else {
    ctx.fillStyle = nodeColor
    ctx.fill()
    // Stroke the same path — no need to rebuild it
    ctx.strokeStyle = rc.themeSubtleBorder
    ctx.lineWidth = 0.3
    ctx.stroke()
  }
}

// --- Icons/images rendering ---

const drawNodeIcon = (
  ctx: CanvasRenderingContext2D,
  node: GraphNode,
  x: number,
  y: number,
  size: number,
  shape: NodeShape,
  isOutlined: boolean,
  isHighlighted: boolean,
  hasAnyHighlight: boolean,
  theme: string
) => {
  const iconColor = isOutlined ? (theme === 'dark' ? '#FFFFFF' : '#000000') : '#FFFFFF'
  const visual = getNodeVisual(node, iconColor)
  if (!visual) return

  const iconAlpha = hasAnyHighlight && !isHighlighted ? 0.5 : 0.9
  const prevAlpha = ctx.globalAlpha
  ctx.globalAlpha = iconAlpha

  if (visual.isExternal) {
    const imgSize = size * 0.9
    drawClippedImage(ctx, visual.image, x, y, imgSize, shape)
  } else {
    const iconSize = size * 1.2
    ctx.drawImage(visual.image, x - iconSize / 2, y - iconSize / 2, iconSize, iconSize)
  }

  ctx.globalAlpha = prevAlpha
}

// --- Label rendering ---

const drawNodeLabel = (
  ctx: CanvasRenderingContext2D,
  node: GraphNode,
  size: number,
  isHighlighted: boolean,
  forceSettings: GraphForceSettings,
  rc: RenderContext,
  bubbleMode = false
) => {
  const label = truncateText(getDisplayLabel(node), 58)
  if (!label) return

  const baseFontSize = Math.max(
    CONSTANTS.MIN_FONT_SIZE,
    (CONSTANTS.NODE_FONT_SIZE * (size / 2)) / rc.globalScale + 2
  )
  const nodeLabelSetting = forceSettings?.nodeLabelFontSize?.value ?? 50
  const fontSize = baseFontSize * (nodeLabelSetting / 100)
  ctx.font = `${fontSize}px Sans-Serif`

  const paddingX = fontSize * 0.4
  const paddingY = fontSize * 0.25
  const bgY = node.y + size + fontSize * 0.45

  if (!bubbleMode || isHighlighted) {
    const textWidth = ctx.measureText(label).width
    const bgWidth = textWidth + paddingX * 2
    const bgHeight = fontSize + paddingY * 2
    const borderRadius = fontSize * 0.3
    const bgX = node.x - bgWidth / 2
    ctx.beginPath()
    ctx.roundRect(bgX, bgY, bgWidth, bgHeight, borderRadius)
    ctx.fillStyle = isHighlighted ? rc.themeLabelBgHighlighted : rc.themeLabelBg
    ctx.fill()

    ctx.strokeStyle = rc.themeLabelBorder
    ctx.lineWidth = 0.1
    ctx.stroke()
  }

  ctx.textAlign = 'center'
  ctx.textBaseline = 'alphabetic'
  ctx.fillStyle = isHighlighted ? rc.themeTextColor : `${rc.themeTextColor}DD`

  const metrics = ctx.measureText(label)
  const textY = bgY + paddingY + metrics.actualBoundingBoxAscent
  ctx.fillText(label, node.x, textY)
}

// --- Mock label (zoomed out) ---

const drawMockLabel = (
  ctx: CanvasRenderingContext2D,
  nodeX: number,
  nodeY: number,
  size: number,
  rc: RenderContext
) => {
  const mockLabelWidth = 15
  const mockLabelHeight = 3
  const mockLabelY = nodeY + size + mockLabelHeight * 0.5
  const mockLabelX = nodeX - mockLabelWidth / 2
  const borderRadius = mockLabelHeight * 0.3

  ctx.beginPath()
  ctx.roundRect(mockLabelX, mockLabelY, mockLabelWidth, mockLabelHeight, borderRadius)
  ctx.fillStyle = rc.themeMockLabelFill
  ctx.fill()
}

// --- Params ---

export interface NodeRenderParams {
  node: GraphNode
  ctx: CanvasRenderingContext2D
  globalScale: number
  forceSettings: GraphForceSettings
  showLabels: boolean
  showIcons: boolean
  isCurrent: (nodeId: string) => boolean
  isSelected: (nodeId: string) => boolean
  theme: string
  highlightNodes: Set<string>
  highlightLinks: Set<string>
  hoverNode: string | null
  rc: RenderContext
  bubbleMode?: boolean
}

// --- Card layout constants ---

const CARD_BASE = {
  iconSize: 7,
  paddingX: 4,
  paddingY: 3,
  gap: 3,
  typeFontSize: 3.5,
  labelFontSize: 4.5,
  borderRadius: 3,
  accentWidth: 1.5
} as const

const getCardScale = (node: GraphNode, forceSettings: GraphForceSettings) => {
  const size = calculateNodeSize(node, forceSettings, true, 1)
  return Math.max(0.5, size / 5)
}

const getCardDimensions = (
  node: GraphNode,
  ctx: CanvasRenderingContext2D,
  forceSettings: GraphForceSettings
) => {
  const s = getCardScale(node, forceSettings)
  const label = truncateText(getDisplayLabel(node), 40)
  const typeText = node.nodeType || ''

  const labelFontSize = CARD_BASE.labelFontSize * s
  const typeFontSize = CARD_BASE.typeFontSize * s
  const iconSize = CARD_BASE.iconSize * s
  const paddingX = CARD_BASE.paddingX * s
  const gap = CARD_BASE.gap * s
  const paddingY = CARD_BASE.paddingY * s

  ctx.font = `bold ${labelFontSize}px Sans-Serif`
  const labelWidth = ctx.measureText(label).width

  ctx.font = `${typeFontSize}px Sans-Serif`
  const typeWidth = ctx.measureText(typeText).width

  const textWidth = Math.max(labelWidth, typeWidth)
  const cardWidth = paddingX + iconSize + gap + textWidth + paddingX
  const cardHeight = paddingY + Math.max(iconSize, typeFontSize + 2 * s + labelFontSize) + paddingY

  return { cardWidth, cardHeight, label, typeText, scale: s }
}

// --- Card flag drawing ---

const drawCardFlag = (
  ctx: CanvasRenderingContext2D,
  node: GraphNode,
  cardX: number,
  cardY: number,
  cardWidth: number,
  s: number
) => {
  const flagColor = FLAG_COLORS[node.nodeFlag!]
  if (!flagColor) return

  const cachedFlag = getCachedFlagImage(flagColor.stroke, flagColor.fill)
  if (!cachedFlag?.complete) return

  const fSize = 6 * s
  const prevAlpha = ctx.globalAlpha
  ctx.globalAlpha = 1
  ctx.drawImage(cachedFlag, cardX + cardWidth - fSize * 0.6, cardY - fSize * 0.4, fSize, fSize)
  ctx.globalAlpha = prevAlpha
}

// --- Card-style node renderer ---

const renderCardNode = (params: NodeRenderParams) => {
  const {
    node,
    ctx,
    forceSettings,
    showIcons,
    isCurrent,
    isSelected,
    theme,
    highlightNodes,
    hoverNode,
    rc
  } = params
  const isHighlighted = highlightNodes.has(node.id) || isSelected(node.id) || isCurrent(node.id)
  const isHovered = hoverNode === node.id || isCurrent(node.id)

  const baseColor = getEffectiveNodeColor(node)
  const nodeColor = rc.hasAnyHighlight
    ? isHighlighted
      ? baseColor
      : getDimmedColor(rc, baseColor!)
    : baseColor

  const isOutlined = forceSettings.nodeOutlined?.value ?? false
  const {
    cardWidth,
    cardHeight,
    label,
    typeText,
    scale: s
  } = getCardDimensions(node, ctx, forceSettings)

  const borderRadius = CARD_BASE.borderRadius * s
  const accentWidth = CARD_BASE.accentWidth * s
  const iconSize = CARD_BASE.iconSize * s
  const paddingX = CARD_BASE.paddingX * s
  const paddingY = CARD_BASE.paddingY * s
  const gap = CARD_BASE.gap * s
  const typeFontSize = CARD_BASE.typeFontSize * s
  const labelFontSize = CARD_BASE.labelFontSize * s

  const cardX = node.x - cardWidth / 2
  const cardY = node.y - cardHeight / 2

  // Highlight ring
  if (isHighlighted) {
    const border = 2 / rc.globalScale
    ctx.beginPath()
    ctx.roundRect(
      cardX - border,
      cardY - border,
      cardWidth + border * 2,
      cardHeight + border * 2,
      borderRadius + border
    )
    ctx.fillStyle = isHovered
      ? GRAPH_COLORS.NODE_HIGHLIGHT_HOVER
      : GRAPH_COLORS.NODE_HIGHLIGHT_DEFAULT
    ctx.fill()
  }

  // Card background
  ctx.beginPath()
  ctx.roundRect(cardX, cardY, cardWidth, cardHeight, borderRadius)

  if (isOutlined) {
    ctx.fillStyle = rc.themeBgFill
    ctx.fill()
    ctx.strokeStyle = nodeColor!
    ctx.lineWidth = Math.max(0.5, 0.3 * s)
    ctx.stroke()
  } else {
    ctx.fillStyle = nodeColor!
    ctx.fill()
    ctx.strokeStyle = rc.themeSubtleBorder
    ctx.lineWidth = 0.3
    ctx.stroke()
  }

  // Left color accent bar (outlined only)
  if (isOutlined) {
    ctx.save()
    ctx.beginPath()
    ctx.roundRect(cardX, cardY, cardWidth, cardHeight, borderRadius)
    ctx.clip()
    ctx.fillStyle = nodeColor!
    ctx.fillRect(cardX, cardY, accentWidth, cardHeight)
    ctx.restore()
  }

  const iconX = cardX + paddingX + (isOutlined ? accentWidth : 0)
  const iconY = node.y - iconSize / 2

  // Icon + text only when zoomed in enough
  if (rc.shouldRenderDetails) {
    if (showIcons) {
      const iconColor = isOutlined ? (theme === 'dark' ? '#FFFFFF' : '#000000') : '#FFFFFF'
      const visual = getNodeVisual(node, iconColor)

      if (visual) {
        const iconAlpha = rc.hasAnyHighlight && !isHighlighted ? 0.5 : 0.9
        const prevAlpha = ctx.globalAlpha
        ctx.globalAlpha = iconAlpha
        ctx.drawImage(visual.image, iconX, iconY, iconSize, iconSize)
        ctx.globalAlpha = prevAlpha
      }
    }

    const textX = iconX + iconSize + gap
    const textColor = rc.themeTextColor

    if (typeText) {
      ctx.font = `${typeFontSize}px Sans-Serif`
      ctx.textAlign = 'left'
      ctx.textBaseline = 'top'
      if (isOutlined) {
        ctx.fillStyle = isHighlighted ? `${textColor}AA` : `${textColor}77`
      } else {
        ctx.fillStyle = isHighlighted ? 'rgba(255,255,255,0.7)' : 'rgba(255,255,255,0.5)'
      }
      ctx.fillText(typeText, textX, cardY + paddingY)
    }

    if (label) {
      ctx.font = `bold ${labelFontSize}px Sans-Serif`
      ctx.textAlign = 'left'
      ctx.textBaseline = 'top'
      if (isOutlined) {
        ctx.fillStyle = isHighlighted ? textColor : `${textColor}CC`
      } else {
        ctx.fillStyle = isHighlighted ? '#FFFFFF' : 'rgba(255,255,255,0.85)'
      }
      const labelY = cardY + paddingY + (typeText ? typeFontSize + 2 * s : 0)
      ctx.fillText(label, textX, labelY)
    }
  }

  // Flag
  if (node.nodeFlag) {
    drawCardFlag(ctx, node, cardX, cardY, cardWidth, s)
  }
}

// --- Dot-style node renderer ---

const renderDotNode = (params: NodeRenderParams) => {
  const {
    node,
    ctx,
    forceSettings,
    showLabels,
    showIcons,
    isCurrent,
    isSelected,
    theme,
    highlightNodes,
    hoverNode,
    rc,
    bubbleMode = false
  } = params
  const size = calculateNodeSize(
    node,
    forceSettings,
    rc.shouldRenderDetails,
    CONSTANTS.ZOOMED_OUT_SIZE_MULTIPLIER
  )

  const isHighlighted = highlightNodes.has(node.id) || isSelected(node.id) || isCurrent(node.id)
  const isHovered = hoverNode === node.id || isCurrent(node.id)
  const shape: NodeShape = node.nodeShape ?? 'circle'

  // Highlight ring
  if (isHighlighted) {
    const borderWidth = 3 / rc.globalScale
    drawNodePath(ctx, node.x, node.y, size + borderWidth, shape)
    ctx.fillStyle = isHovered
      ? GRAPH_COLORS.NODE_HIGHLIGHT_HOVER
      : GRAPH_COLORS.NODE_HIGHLIGHT_DEFAULT
    ctx.fill()
  }

  const baseColor = getEffectiveNodeColor(node)!
  const nodeColor = rc.hasAnyHighlight
    ? isHighlighted
      ? baseColor
      : getDimmedColor(rc, baseColor)
    : baseColor

  // Soft outer glow halo for bubbles (stronger red glow on High/Critical findings & CVEs)
  if (!rc.hasAnyHighlight || isHighlighted) {
    if (isHighSeverityAlert(node)) {
      ctx.save()
      drawNodePath(ctx, node.x, node.y, size * 1.9, shape)
      ctx.fillStyle = 'rgba(239, 68, 68, 0.28)'
      ctx.fill()
      ctx.restore()
    } else if (bubbleMode) {
      ctx.save()
      drawNodePath(ctx, node.x, node.y, size * 1.55, shape)
      ctx.globalAlpha = isHighlighted ? 0.34 : 0.2
      ctx.fillStyle = nodeColor
      ctx.fill()
      ctx.restore()
    }
  }

  const isOutlined = bubbleMode || (forceSettings.nodeOutlined?.value ?? false)

  // Draw shape (fill + stroke in one path)
  drawNodeShape(ctx, node.x, node.y, size, shape, nodeColor, isOutlined, rc)

  // Flag
  if (node.nodeFlag) {
    drawFlag(ctx, node, size)
  }

  // Zoomed out: mock label and early return
  if (!rc.shouldRenderDetails) {
    drawMockLabel(ctx, node.x, node.y, size, rc)
    return
  }

  // Icons
  if (showIcons) {
    drawNodeIcon(
      ctx,
      node,
      node.x,
      node.y,
      size,
      shape,
      isOutlined,
      isHighlighted,
      rc.hasAnyHighlight,
      theme
    )
  }

  // Small Maltego-style type badge pill on top-right corner of dot nodes
  if (rc.shouldRenderDetails) {
    const spec = resolveNodeVisualSpec(node)
    if (spec.badge && !node.nodeFlag) {
      const badgeFontSize = Math.max(1.4, size * 0.34)
      ctx.font = `bold ${badgeFontSize}px Sans-Serif`
      const bw = ctx.measureText(spec.badge).width + badgeFontSize * 0.7
      const bh = badgeFontSize * 1.45
      const bx = node.x + size * 0.48
      const by = node.y - size * 0.92
      ctx.save()
      ctx.beginPath()
      ctx.roundRect(bx - bw / 2, by - bh / 2, bw, bh, bh * 0.35)
      ctx.fillStyle = nodeColor
      ctx.fill()
      ctx.strokeStyle = rc.themeBgFill
      ctx.lineWidth = Math.max(0.25, 0.4 / rc.globalScale)
      ctx.stroke()
      ctx.fillStyle = '#FFFFFF'
      ctx.textAlign = 'center'
      ctx.textBaseline = 'middle'
      ctx.fillText(spec.badge, bx, by + badgeFontSize * 0.05)
      ctx.restore()
    }
  }

  // Labels
  if (showLabels) {
    drawNodeLabel(ctx, node, size, isHighlighted, forceSettings, rc, bubbleMode)
  }
}

// --- Collapsible stack / group card renderer (Organized Tree mode) ---

const GROUP_CARD_W = 36
const GROUP_CARD_H = 22

const renderGroupCardNode = (params: NodeRenderParams) => {
  const { node, ctx, rc, hoverNode } = params
  const meta = getGroupCardMetadata(node)
  if (!meta) return

  const spec = resolveNodeVisualSpec(node)
  const isHovered = hoverNode === node.id
  const cardW = GROUP_CARD_W
  const cardH = GROUP_CARD_H
  const x = node.x - cardW / 2
  const y = node.y - cardH / 2
  const r = 2.6

  // Subtle stack effect layers behind the main card
  ctx.save()
  ctx.beginPath()
  ctx.roundRect(x + 1.6, y + 1.6, cardW, cardH, r)
  ctx.fillStyle = rc.themeBgFill
  ctx.fill()
  ctx.strokeStyle = `${spec.color}66`
  ctx.lineWidth = 0.35
  ctx.stroke()

  ctx.beginPath()
  ctx.roundRect(x + 0.8, y + 0.8, cardW, cardH, r)
  ctx.fillStyle = rc.themeBgFill
  ctx.fill()
  ctx.strokeStyle = `${spec.color}88`
  ctx.lineWidth = 0.35
  ctx.stroke()

  // Main card surface
  ctx.beginPath()
  ctx.roundRect(x, y, cardW, cardH, r)
  ctx.fillStyle = rc.themeBgFill
  ctx.fill()
  ctx.strokeStyle = isHovered ? '#FFFFFF' : spec.color
  ctx.lineWidth = isHovered ? 0.9 : 0.6
  ctx.stroke()

  // Header band
  ctx.save()
  ctx.beginPath()
  ctx.roundRect(x, y, cardW, 6.2, r)
  ctx.clip()
  ctx.fillStyle = `${spec.color}28`
  ctx.fillRect(x, y, cardW, 6.2)
  ctx.restore()

  // Header icon + Type (count)
  const icon = getCachedImage(meta.childType, spec.color)
  if (icon?.complete) {
    ctx.drawImage(icon, x + 2, y + 1.2, 3.8, 3.8)
  }

  ctx.font = 'bold 2.8px Sans-Serif'
  ctx.textAlign = 'left'
  ctx.textBaseline = 'middle'
  ctx.fillStyle = rc.themeTextColor
  ctx.fillText(truncateText(`${spec.label} (${meta.count})`, 22), x + 6.6, y + 3.2)

  // Preview list rows
  ctx.font = '2.1px Sans-Serif'
  ctx.fillStyle = `${rc.themeTextColor}BB`
  const maxLines = 3
  const lines = meta.previewItems.slice(0, maxLines)
  lines.forEach((item, idx) => {
    ctx.fillText(truncateText(item, 24), x + 2.4, y + 9 + idx * 3.1)
  })

  // Footer expand prompt
  const remaining = Math.max(0, meta.count - maxLines)
  const footerText = remaining > 0 ? `▸ +${remaining} more (click)` : '▸ Click to expand'
  ctx.font = 'bold 2px Sans-Serif'
  ctx.fillStyle = spec.color
  ctx.fillText(footerText, x + 2.4, y + cardH - 2.4)
  ctx.restore()
}

// --- Main dispatcher ---

export const renderNode = (params: NodeRenderParams) => {
  if (!isInViewport(params.node.x, params.node.y, params.ctx)) return

  if (isGroupCardNode(params.node)) {
    renderGroupCardNode(params)
    return
  }

  const isDotStyle = params.bubbleMode || (params.forceSettings?.dotStyle?.value ?? true)
  if (isDotStyle) {
    renderDotNode(params)
  } else {
    renderCardNode(params)
  }
}

// --- Shape edge distance (for link/arrow positioning) ---

const rectEdgeDistance = (angle: number, halfW: number, halfH: number): number => {
  const absC = Math.abs(Math.cos(angle))
  const absS = Math.abs(Math.sin(angle))
  if (absC < 1e-6) return halfH
  if (absS < 1e-6) return halfW
  return Math.min(halfW / absC, halfH / absS)
}

const squareEdgeDistance = (angle: number, size: number): number => {
  return rectEdgeDistance(angle, size, size)
}

const hexEdgeDistance = (angle: number, size: number): number => {
  const apothem = (size * SQRT3) / 2
  const a = ((angle % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2)
  const sectorCenter = Math.round(a / (Math.PI / 3)) * (Math.PI / 3)
  const offset = a - sectorCenter
  return apothem / Math.cos(offset)
}

const triangleEdgeDistance = (angle: number, size: number): number => {
  const h = size * SQRT3
  const vertices = [
    { x: 0, y: -h / 2 },
    { x: size, y: h / 2 },
    { x: -size, y: h / 2 }
  ]

  const dx = Math.cos(angle)
  const dy = Math.sin(angle)
  let minDist = Infinity

  for (let i = 0; i < 3; i++) {
    const v1 = vertices[i]
    const v2 = vertices[(i + 1) % 3]
    const ex = v2.x - v1.x
    const ey = v2.y - v1.y
    const denom = dx * ey - dy * ex
    if (Math.abs(denom) < 1e-10) continue

    const t = (v1.x * ey - v1.y * ex) / denom
    const s = (v1.x * dy - v1.y * dx) / denom
    if (t > 0 && s >= 0 && s <= 1) {
      minDist = Math.min(minDist, t)
    }
  }

  return minDist === Infinity ? size : minDist
}

const shapeEdgeDistance = (angle: number, size: number, shape: NodeShape): number => {
  switch (shape) {
    case 'square':
      return squareEdgeDistance(angle, size)
    case 'hexagon':
      return hexEdgeDistance(angle, size)
    case 'triangle':
      return triangleEdgeDistance(angle, size)
    case 'circle':
    default:
      return size
  }
}

export const getNodeEdgeDistance = (
  node: GraphNode,
  angle: number,
  forceSettings: GraphForceSettings,
  ctx: CanvasRenderingContext2D,
  shouldRenderDetails: boolean
): number => {
  if (isGroupCardNode(node)) {
    return rectEdgeDistance(angle, GROUP_CARD_W / 2, GROUP_CARD_H / 2)
  }

  const isDotStyle = forceSettings?.dotStyle?.value ?? true

  if (!isDotStyle) {
    const { cardWidth, cardHeight } = getCardDimensions(node, ctx, forceSettings)
    return rectEdgeDistance(angle, cardWidth / 2, cardHeight / 2)
  }

  const size = calculateNodeSize(
    node,
    forceSettings,
    shouldRenderDetails,
    CONSTANTS.ZOOMED_OUT_SIZE_MULTIPLIER
  )
  const shape: NodeShape = node.nodeShape ?? 'circle'
  return shapeEdgeDistance(angle, size, shape)
}

// --- Pointer area paint (hitbox) ---

export const paintNodePointerArea = (
  node: GraphNode,
  color: string,
  ctx: CanvasRenderingContext2D,
  forceSettings: GraphForceSettings
) => {
  if (isGroupCardNode(node)) {
    ctx.fillStyle = color
    ctx.fillRect(node.x - GROUP_CARD_W / 2, node.y - GROUP_CARD_H / 2, GROUP_CARD_W, GROUP_CARD_H)
    return
  }

  const isDotStyle = forceSettings?.dotStyle?.value ?? true

  if (isDotStyle) {
    const size = calculateNodeSize(node, forceSettings, true, CONSTANTS.ZOOMED_OUT_SIZE_MULTIPLIER)
    ctx.beginPath()
    ctx.arc(node.x, node.y, size, 0, 2 * Math.PI)
    ctx.fillStyle = color
    ctx.fill()
  } else {
    const { cardWidth, cardHeight } = getCardDimensions(node, ctx, forceSettings)
    ctx.fillStyle = color
    ctx.fillRect(node.x - cardWidth / 2, node.y - cardHeight / 2, cardWidth, cardHeight)
  }
}
