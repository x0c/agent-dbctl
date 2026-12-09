import { Button, CopyButton, Input } from '@x0c/ui'
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  ListTree,
  Maximize2,
  Search,
  WrapText,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useI18n } from '../lib/i18n'
import {
  analyzeQuery,
  computeLineStates,
  formatByteSize,
  formatQuery,
  tokenizeCodeLine,
  type AnalyzedStatement,
  type CodeTokenKind,
  type LexLineState,
  type QueryFamily,
} from '../lib/queryAnalyzer'

const LINE_HEIGHT_PX = 20
const VIRTUAL_THRESHOLD_LINES = 600
const WRAP_CHUNK_SIZE = 400
const OVERSCAN_LINES = 25

function tokenCssColor(kind: CodeTokenKind): string | undefined {
  switch (kind) {
    case 'keyword':
      return 'var(--sql-keyword)'
    case 'string':
      return 'var(--sql-string)'
    case 'number':
      return 'var(--sql-number)'
    case 'comment':
      return 'var(--sql-comment)'
    case 'ident':
      return 'var(--sql-ident)'
    case 'fn':
      return 'var(--sql-fn)'
    case 'operator':
      return 'var(--sql-operator)'
    default:
      return undefined
  }
}

function statementBadgeStyle(stmt: AnalyzedStatement): string {
  if (stmt.category === 'destructive' || stmt.warnings.length > 0) {
    return 'border-[var(--destructive)]/35 bg-[var(--destructive)]/12 text-[var(--destructive)]'
  }
  if (stmt.category === 'ddl') {
    return 'border-[var(--warning)]/40 bg-[var(--warning)]/12 text-[var(--warning)]'
  }
  if (stmt.category === 'write') {
    return 'border-foreground/20 bg-muted text-foreground'
  }
  if (stmt.category === 'read') {
    return 'border-[var(--success)]/30 bg-[var(--success)]/10 text-[var(--success)]'
  }
  return 'border-border bg-muted/60 text-muted-foreground'
}

interface HighlightRange {
  start: number
  end: number
  kind: 'active-search' | 'search' | 'fragment'
}

function findLineHighlights(
  line: string,
  searchNeedle: string,
  isActiveSearchLine: boolean,
  activeOccurrenceInLine: number,
  fragments: string[],
): HighlightRange[] {
  const ranges: HighlightRange[] = []
  const lowerLine = line.toLowerCase()

  if (fragments.length > 0) {
    for (const frag of fragments) {
      const f = frag.trim()
      if (!f || f.length > line.length) continue
      const lf = f.toLowerCase()
      let from = 0
      while (from < lowerLine.length) {
        const idx = lowerLine.indexOf(lf, from)
        if (idx < 0) break
        ranges.push({ start: idx, end: idx + f.length, kind: 'fragment' })
        from = idx + Math.max(1, f.length)
      }
    }
  }

  if (searchNeedle) {
    const ln = searchNeedle.toLowerCase()
    let from = 0
    let occ = 0
    while (from < lowerLine.length) {
      const idx = lowerLine.indexOf(ln, from)
      if (idx < 0) break
      ranges.push({
        start: idx,
        end: idx + searchNeedle.length,
        kind: isActiveSearchLine && occ === activeOccurrenceInLine ? 'active-search' : 'search',
      })
      occ++
      from = idx + Math.max(1, searchNeedle.length)
    }
  }

  if (ranges.length <= 1) return ranges
  ranges.sort((a, b) => a.start - b.start || b.end - a.end)
  // Resolve overlaps preferring active-search > search > fragment
  const priority = { 'active-search': 3, search: 2, fragment: 1 } as const
  const merged: HighlightRange[] = []
  for (const r of ranges) {
    const prev = merged[merged.length - 1]
    if (!prev || r.start >= prev.end) {
      merged.push(r)
    } else if (priority[r.kind] > priority[prev.kind]) {
      if (r.start > prev.start) {
        merged[merged.length - 1] = { start: prev.start, end: r.start, kind: prev.kind }
        merged.push(r)
      } else {
        merged[merged.length - 1] = r
      }
    }
  }
  return merged
}

function renderTokenWithHighlights(
  tokenText: string,
  tokenStart: number,
  color: string | undefined,
  highlights: HighlightRange[],
  isKeyword: boolean,
  isComment: boolean,
) {
  const tokenEnd = tokenStart + tokenText.length
  const overlapping = highlights.filter((h) => h.end > tokenStart && h.start < tokenEnd)
  const baseStyle = {
    color,
    fontWeight: isKeyword ? 600 : undefined,
    fontStyle: isComment ? ('italic' as const) : undefined,
  }

  if (overlapping.length === 0) {
    return <span style={baseStyle}>{tokenText}</span>
  }

  const parts: Array<{ text: string; kind?: HighlightRange['kind'] }> = []
  let cursor = tokenStart
  for (const h of overlapping) {
    const hs = Math.max(h.start, tokenStart)
    const he = Math.min(h.end, tokenEnd)
    if (hs > cursor) {
      parts.push({ text: tokenText.slice(cursor - tokenStart, hs - tokenStart) })
    }
    if (he > hs) {
      parts.push({ text: tokenText.slice(hs - tokenStart, he - tokenStart), kind: h.kind })
    }
    cursor = Math.max(cursor, he)
  }
  if (cursor < tokenEnd) {
    parts.push({ text: tokenText.slice(cursor - tokenStart) })
  }

  return (
    <span style={baseStyle}>
      {parts.map((part, i) => {
        if (!part.kind) return <span key={i}>{part.text}</span>
        const cls =
          part.kind === 'active-search'
            ? 'rounded-[2px] bg-[var(--warning)]/40 ring-1 ring-[var(--warning)] text-foreground'
            : part.kind === 'search'
              ? 'rounded-[2px] bg-primary/20 text-foreground'
              : 'rounded-[2px] bg-[var(--warning)]/25 ring-1 ring-[var(--warning)]/60'
        return (
          <mark key={i} className={cls}>
            {part.text}
          </mark>
        )
      })}
    </span>
  )
}

function CodeLineRow({
  lineNumber,
  lineText,
  family,
  lineState,
  wrapLines,
  isHighlightedStmt,
  isActiveSearchLine,
  activeOccInLine,
  searchNeedle,
  fragments,
}: {
  lineNumber: number
  lineText: string
  family: QueryFamily
  lineState?: LexLineState
  wrapLines: boolean
  isHighlightedStmt: boolean
  isActiveSearchLine: boolean
  activeOccInLine: number
  searchNeedle: string
  fragments: string[]
}) {
  const tokens = useMemo(
    () => tokenizeCodeLine(lineText, family, lineState),
    [lineText, family, lineState],
  )
  const highlights = useMemo(
    () =>
      findLineHighlights(lineText, searchNeedle, isActiveSearchLine, activeOccInLine, fragments),
    [lineText, searchNeedle, isActiveSearchLine, activeOccInLine, fragments],
  )

  let offset = 0
  return (
    <div
      className={`group flex min-h-[20px] items-start border-l-2 ${
        isActiveSearchLine
          ? 'border-l-[var(--warning)] bg-[var(--warning)]/10'
          : isHighlightedStmt
            ? 'border-l-primary bg-primary/[0.06]'
            : 'border-l-transparent hover:bg-muted/40'
      }`}
    >
      <span className="w-11 shrink-0 select-none pr-2.5 text-right font-mono text-[11px] leading-[20px] text-muted-foreground/60 tabular-nums">
        {lineNumber}
      </span>
      <code
        className={`min-w-0 flex-1 pr-4 font-mono text-[12.5px] leading-[20px] text-foreground ${
          wrapLines ? 'whitespace-pre-wrap break-words' : 'whitespace-pre'
        }`}
      >
        {tokens.length === 0 ? (
          '\u00A0'
        ) : (
          tokens.map((tok, idx) => {
            const start = offset
            offset += tok.text.length
            return (
              <span key={idx}>
                {renderTokenWithHighlights(
                  tok.text,
                  start,
                  tokenCssColor(tok.kind),
                  highlights,
                  tok.kind === 'keyword',
                  tok.kind === 'comment',
                )}
              </span>
            )
          })
        )}
      </code>
    </div>
  )
}

interface SearchMatch {
  line: number // 1-based
  occInLine: number
}

export function QueryReviewViewer({
  queryText,
  engine,
  highlightFragments = [],
  jumpTarget,
  isFullscreen = false,
  onOpenFullscreen,
  viewportClassName = 'min-h-[140px] max-h-[56vh]',
}: {
  queryText: string
  engine: string
  highlightFragments?: string[]
  jumpTarget?: { fragment?: string; seq: number } | null
  isFullscreen?: boolean
  onOpenFullscreen?: () => void
  viewportClassName?: string
}) {
  const { t } = useI18n()

  const rawAnalysis = useMemo(() => analyzeQuery(queryText, engine), [queryText, engine])
  const formattedResult = useMemo(() => formatQuery(queryText, engine), [queryText, engine])

  const [viewMode, setViewMode] = useState<'raw' | 'formatted'>(() =>
    rawAnalysis.isSingleLongLine && formattedResult.changed ? 'formatted' : 'raw',
  )
  const [wrapLines, setWrapLines] = useState<boolean>(() => rawAnalysis.isSingleLongLine)
  const [outlineOpen, setOutlineOpen] = useState<boolean>(
    () => isFullscreen && rawAnalysis.statements.length > 1,
  )
  const [outlineFilter, setOutlineFilter] = useState<'all' | 'risky'>('all')
  const [activeStmtRange, setActiveStmtRange] = useState<{ startLine: number; endLine: number } | null>(null)

  const [searchOpen, setSearchOpen] = useState(false)
  const [searchText, setSearchText] = useState('')
  const [activeMatchIdx, setActiveMatchIdx] = useState(0)

  const [scrollTop, setScrollTop] = useState(0)
  const [viewportHeight, setViewportHeight] = useState(420)
  const [wrapVisibleLimit, setWrapVisibleLimit] = useState(WRAP_CHUNK_SIZE)

  const scrollRef = useRef<HTMLDivElement | null>(null)
  const searchInputRef = useRef<HTMLInputElement | null>(null)

  // Reset view preferences when switching to a different query
  useEffect(() => {
    setViewMode(rawAnalysis.isSingleLongLine && formattedResult.changed ? 'formatted' : 'raw')
    setWrapLines(rawAnalysis.isSingleLongLine)
    setOutlineOpen(isFullscreen && rawAnalysis.statements.length > 1)
    setOutlineFilter('all')
    setActiveStmtRange(null)
    setSearchText('')
    setActiveMatchIdx(0)
    setWrapVisibleLimit(WRAP_CHUNK_SIZE)
    setScrollTop(0)
    if (scrollRef.current) {
      scrollRef.current.scrollTop = 0
    }
  }, [queryText, engine, rawAnalysis.isSingleLongLine, rawAnalysis.statements.length, formattedResult.changed])

  const displayText =
    viewMode === 'formatted' && formattedResult.changed ? formattedResult.text : queryText

  const activeAnalysis = useMemo(
    () =>
      viewMode === 'formatted' && formattedResult.changed
        ? analyzeQuery(displayText, engine)
        : rawAnalysis,
    [viewMode, formattedResult.changed, displayText, engine, rawAnalysis],
  )

  const lines = useMemo(() => displayText.split('\n'), [displayText])
  const lineStates = useMemo(
    () => computeLineStates(lines, activeAnalysis.family),
    [lines, activeAnalysis.family],
  )

  // Measure scroll viewport height for virtualization
  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    const measure = () => setViewportHeight(el.clientHeight || 420)
    measure()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [isFullscreen, outlineOpen])

  const searchMatches = useMemo<SearchMatch[]>(() => {
    const needle = searchText.trim().toLowerCase()
    if (!needle) return []
    const out: SearchMatch[] = []
    for (let i = 0; i < lines.length; i++) {
      const lower = lines[i].toLowerCase()
      let from = 0
      let occ = 0
      while (from < lower.length) {
        const idx = lower.indexOf(needle, from)
        if (idx < 0) break
        out.push({ line: i + 1, occInLine: occ })
        occ++
        from = idx + Math.max(1, needle.length)
      }
    }
    return out
  }, [lines, searchText])

  useEffect(() => {
    setActiveMatchIdx(0)
  }, [searchText, displayText])

  const scrollToLine = (lineNumber: number) => {
    const clamped = Math.max(1, Math.min(lines.length, lineNumber))
    if (wrapLines && clamped > wrapVisibleLimit) {
      setWrapVisibleLimit(Math.min(lines.length, clamped + 120))
    }
    requestAnimationFrame(() => {
      const el = scrollRef.current
      if (!el) return
      if (!wrapLines) {
        const targetTop = Math.max(0, (clamped - 2) * LINE_HEIGHT_PX)
        el.scrollTo({ top: targetTop, behavior: 'auto' })
        setScrollTop(targetTop)
      }
      requestAnimationFrame(() => {
        const row = el.querySelector<HTMLElement>(`[data-line="${clamped}"]`)
        if (row) {
          row.scrollIntoView({ block: 'center', behavior: 'smooth' })
        }
      })
    })
  }

  // Handle jump requests from matched_rules fragment chips
  useEffect(() => {
    if (!jumpTarget?.fragment) return
    const needle = jumpTarget.fragment.trim()
    if (!needle) return
    setSearchOpen(true)
    setSearchText(needle)
    const lowerNeedle = needle.toLowerCase()
    const idx = lines.findIndex((l) => l.toLowerCase().includes(lowerNeedle))
    if (idx >= 0) {
      scrollToLine(idx + 1)
    }
  }, [jumpTarget])

  const activeSearchMatch = searchMatches[activeMatchIdx] ?? null

  const stepSearch = (delta: 1 | -1) => {
    if (searchMatches.length === 0) return
    const nextIdx = (activeMatchIdx + delta + searchMatches.length) % searchMatches.length
    setActiveMatchIdx(nextIdx)
    scrollToLine(searchMatches[nextIdx].line)
  }

  const jumpToStatement = (stmt: AnalyzedStatement) => {
    setActiveStmtRange({ startLine: stmt.startLine, endLine: stmt.endLine })
    scrollToLine(stmt.startLine)
  }

  const jumpToFirstWarning = (warn: 'no_where' | 'destructive') => {
    const match = activeAnalysis.statements.find((s) => s.warnings.includes(warn))
    if (match) {
      jumpToStatement(match)
    }
  }

  const riskyStatements = useMemo(
    () =>
      activeAnalysis.statements.filter(
        (s) =>
          s.category === 'destructive' ||
          s.category === 'ddl' ||
          s.category === 'write' ||
          s.category === 'admin' ||
          s.warnings.length > 0,
      ),
    [activeAnalysis.statements],
  )

  const displayedStatements =
    outlineFilter === 'risky' && riskyStatements.length > 0
      ? riskyStatements
      : activeAnalysis.statements

  const isVirtualized = lines.length > VIRTUAL_THRESHOLD_LINES && !wrapLines
  const isChunkedWrap = lines.length > VIRTUAL_THRESHOLD_LINES && wrapLines

  const startLineIdx = isVirtualized
    ? Math.max(0, Math.floor(scrollTop / LINE_HEIGHT_PX) - OVERSCAN_LINES)
    : 0
  const endLineIdx = isVirtualized
    ? Math.min(
        lines.length,
        Math.ceil((scrollTop + viewportHeight) / LINE_HEIGHT_PX) + OVERSCAN_LINES,
      )
    : isChunkedWrap
      ? Math.min(lines.length, wrapVisibleLimit)
      : lines.length

  const visibleLines = lines.slice(startLineIdx, endLineIdx)
  const hasLongRawLine = viewMode === 'raw' && lines.some((l) => l.length > 600)

  const statsLabel =
    activeAnalysis.statements.length > 1
      ? t('approvals.query.stats', {
          stmts: activeAnalysis.statements.length,
          lines: lines.length,
          size: formatByteSize(rawAnalysis.byteSize),
        })
      : t('approvals.query.statsSingle', {
          lines: lines.length,
          size: formatByteSize(rawAnalysis.byteSize),
        })

  const outlineList = activeAnalysis.statements.length > 1 && outlineOpen && (
    <div
      className={
        isFullscreen
          ? 'flex w-full shrink-0 flex-col border-b border-border bg-muted/20 lg:w-72 lg:border-r lg:border-b-0'
          : 'border-b border-border bg-muted/20'
      }
    >
      <div className="flex items-center justify-between gap-2 border-b border-border/70 px-3 py-1.5 text-[11px]">
        <span className="font-medium text-muted-foreground">
          {t('approvals.query.outline', { count: activeAnalysis.statements.length })}
        </span>
        {activeAnalysis.statements.length > 3 &&
          riskyStatements.length > 0 &&
          riskyStatements.length < activeAnalysis.statements.length && (
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setOutlineFilter('all')}
                className={`cursor-pointer rounded px-1.5 py-0.5 font-medium transition-colors ${
                  outlineFilter === 'all'
                    ? 'bg-foreground/10 text-foreground'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                {t('approvals.query.filterAll', { count: activeAnalysis.statements.length })}
              </button>
              <button
                type="button"
                onClick={() => setOutlineFilter('risky')}
                className={`cursor-pointer rounded px-1.5 py-0.5 font-medium transition-colors ${
                  outlineFilter === 'risky'
                    ? 'bg-[var(--warning)]/20 text-[var(--warning)]'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                {t('approvals.query.filterRisky', { count: riskyStatements.length })}
              </button>
            </div>
          )}
      </div>
      <div
        className={`divide-y divide-border/50 overflow-y-auto ${
          isFullscreen ? 'max-h-44 lg:max-h-none lg:flex-1' : 'max-h-40'
        }`}
      >
        {displayedStatements.map((stmt) => {
          const isActive =
            activeStmtRange?.startLine === stmt.startLine &&
            activeStmtRange?.endLine === stmt.endLine
          const label = stmt.tables.length > 0 ? stmt.tables.join(', ') : stmt.preview
          return (
            <button
              key={stmt.index}
              type="button"
              onClick={() => jumpToStatement(stmt)}
              className={`flex h-8 w-full cursor-pointer items-center gap-2 px-3 text-left text-xs transition-colors ${
                isActive ? 'bg-primary/10' : 'hover:bg-muted/60'
              }`}
              title={stmt.preview}
            >
              <span className="w-5 shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">
                #{stmt.index}
              </span>
              <span
                className={`shrink-0 rounded border px-1.5 py-0.2 font-mono text-[10px] font-semibold uppercase ${statementBadgeStyle(stmt)}`}
              >
                {stmt.type}
              </span>
              <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-foreground">
                {label}
              </span>
              {stmt.warnings.includes('no_where') && (
                <span className="shrink-0 rounded bg-[var(--destructive)]/15 px-1.5 py-0.5 text-[10px] font-medium text-[var(--destructive)]">
                  {t('approvals.query.noWhereBadge')}
                </span>
              )}
              {stmt.warnings.includes('destructive') && !stmt.warnings.includes('no_where') && (
                <span className="shrink-0 rounded bg-[var(--destructive)]/15 px-1.5 py-0.5 text-[10px] font-medium text-[var(--destructive)]">
                  {t('approvals.query.destructiveBadge')}
                </span>
              )}
              <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">
                L{stmt.startLine}
              </span>
            </button>
          )
        })}
      </div>
    </div>
  )

  return (
    <div className={isFullscreen ? 'flex min-h-0 flex-1 flex-col' : 'flex flex-col'}>
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/25 px-4 py-1.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-xs text-muted-foreground tabular-nums">{statsLabel}</span>
          {activeAnalysis.counts.noWhere > 0 && (
            <button
              type="button"
              onClick={() => jumpToFirstWarning('no_where')}
              className="inline-flex cursor-pointer items-center gap-1 rounded border border-[var(--destructive)]/35 bg-[var(--destructive)]/10 px-2 py-0.5 text-[11px] font-medium text-[var(--destructive)] hover:bg-[var(--destructive)]/15"
            >
              <AlertTriangle className="size-3" />
              {t('approvals.query.noWhereChip', { count: activeAnalysis.counts.noWhere })}
            </button>
          )}
          {activeAnalysis.counts.destructive > activeAnalysis.counts.noWhere && (
            <button
              type="button"
              onClick={() => jumpToFirstWarning('destructive')}
              className="inline-flex cursor-pointer items-center gap-1 rounded border border-[var(--warning)]/40 bg-[var(--warning)]/10 px-2 py-0.5 text-[11px] font-medium text-[var(--warning)] hover:bg-[var(--warning)]/15"
            >
              <AlertTriangle className="size-3" />
              {t('approvals.query.destructiveChip', {
                count: activeAnalysis.counts.destructive - activeAnalysis.counts.noWhere,
              })}
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {activeAnalysis.statements.length > 1 && (
            <Button
              type="button"
              size="sm"
              variant={outlineOpen ? 'secondary' : 'ghost'}
              className="h-7 gap-1 px-2 text-xs"
              onClick={() => setOutlineOpen((v) => !v)}
            >
              <ListTree className="size-3.5" />
              <span>{t('approvals.query.outline', { count: activeAnalysis.statements.length })}</span>
            </Button>
          )}

          {searchOpen ? (
            <div className="flex items-center gap-1 rounded-md border border-border bg-background px-1.5 py-0.5">
              <Search className="size-3 text-muted-foreground" />
              <Input
                ref={searchInputRef}
                value={searchText}
                onChange={(e) => setSearchText(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault()
                    stepSearch(e.shiftKey ? -1 : 1)
                  } else if (e.key === 'Escape') {
                    setSearchOpen(false)
                    setSearchText('')
                  }
                }}
                placeholder={t('approvals.query.searchPlaceholder')}
                className="h-6 w-32 border-0 bg-transparent px-1 text-xs shadow-none focus-visible:ring-0 sm:w-40"
              />
              {searchText.trim() && (
                <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                  {searchMatches.length > 0
                    ? `${activeMatchIdx + 1}/${searchMatches.length}`
                    : '0/0'}
                </span>
              )}
              <button
                type="button"
                onClick={() => stepSearch(-1)}
                disabled={searchMatches.length === 0}
                aria-label={t('approvals.query.prevMatch')}
                className="cursor-pointer rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-40"
              >
                <ChevronUp className="size-3.5" />
              </button>
              <button
                type="button"
                onClick={() => stepSearch(1)}
                disabled={searchMatches.length === 0}
                aria-label={t('approvals.query.nextMatch')}
                className="cursor-pointer rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-40"
              >
                <ChevronDown className="size-3.5" />
              </button>
              <button
                type="button"
                onClick={() => {
                  setSearchOpen(false)
                  setSearchText('')
                }}
                aria-label={t('approvals.query.closeSearch')}
                className="cursor-pointer rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
              >
                <X className="size-3.5" />
              </button>
            </div>
          ) : (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              className="h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
              aria-label={t('approvals.query.searchToggle')}
              title={t('approvals.query.searchToggle')}
              onClick={() => {
                setSearchOpen(true)
                requestAnimationFrame(() => searchInputRef.current?.focus())
              }}
            >
              <Search className="size-3.5" />
            </Button>
          )}

          {formattedResult.changed && (
            <div className="flex h-7 items-center rounded-md border border-border bg-background p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setViewMode('raw')}
                className={`h-full cursor-pointer rounded-sm px-2 font-medium transition-colors ${
                  viewMode === 'raw'
                    ? 'bg-primary text-primary-foreground'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                {t('approvals.query.raw')}
              </button>
              <button
                type="button"
                onClick={() => setViewMode('formatted')}
                className={`h-full cursor-pointer rounded-sm px-2 font-medium transition-colors ${
                  viewMode === 'formatted'
                    ? 'bg-primary text-primary-foreground'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                {t('approvals.query.formatted')}
              </button>
            </div>
          )}

          <Button
            type="button"
            size="sm"
            variant={wrapLines ? 'secondary' : 'ghost'}
            className="h-7 gap-1 px-2 text-xs"
            onClick={() => setWrapLines((v) => !v)}
            aria-label={t('approvals.query.wrap')}
            title={t('approvals.query.wrap')}
          >
            <WrapText className="size-3.5" />
            {isFullscreen && <span>{t('approvals.query.wrap')}</span>}
          </Button>

          <CopyButton
            value={queryText}
            label={t('approvals.query.copy')}
            copiedLabel={t('approvals.query.copied')}
            className="h-7 px-2 text-xs"
            showLabel={isFullscreen}
          />

          {onOpenFullscreen && !isFullscreen && (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              className="h-7 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
              onClick={onOpenFullscreen}
              aria-label={t('approvals.query.fullscreen')}
              title={t('approvals.query.fullscreen')}
            >
              <Maximize2 className="size-3.5" />
            </Button>
          )}
        </div>
      </div>

      {hasLongRawLine && formattedResult.changed && (
        <div className="flex items-center justify-between gap-2 border-b border-border bg-muted/20 px-4 py-1.5 text-xs text-muted-foreground">
          <span>
            {t('approvals.query.truncatedLongLine', {
              len: Math.max(...lines.map((l) => l.length)),
            })}
          </span>
          <button
            type="button"
            onClick={() => setViewMode('formatted')}
            className="cursor-pointer font-medium text-foreground underline underline-offset-2"
          >
            {t('approvals.query.formatted')}
          </button>
        </div>
      )}

      {/* Body: Outline + Code Viewport */}
      <div
        className={
          isFullscreen
            ? 'flex min-h-0 flex-1 flex-col lg:flex-row'
            : 'flex flex-col'
        }
      >
        {isFullscreen ? outlineList : outlineList}

        <div
          ref={scrollRef}
          onScroll={(e) => {
            if (isVirtualized) {
              setScrollTop(e.currentTarget.scrollTop)
            }
          }}
          className={`overflow-auto bg-background py-2.5 ${
            isFullscreen ? 'min-h-0 flex-1' : viewportClassName
          }`}
        >
          {isVirtualized ? (
            <div className="min-w-max" style={{ height: `${lines.length * LINE_HEIGHT_PX}px`, position: 'relative' }}>
              <div
                style={{
                  transform: `translateY(${startLineIdx * LINE_HEIGHT_PX}px)`,
                }}
              >
                {visibleLines.map((line, i) => {
                  const lineNo = startLineIdx + i + 1
                  const isHighlightedStmt =
                    activeStmtRange != null &&
                    lineNo >= activeStmtRange.startLine &&
                    lineNo <= activeStmtRange.endLine
                  const isActiveSearchLine = activeSearchMatch?.line === lineNo
                  return (
                    <div key={lineNo} data-line={lineNo}>
                      <CodeLineRow
                        lineNumber={lineNo}
                        lineText={line}
                        family={activeAnalysis.family}
                        lineState={lineStates[lineNo - 1]}
                        wrapLines={false}
                        isHighlightedStmt={isHighlightedStmt}
                        isActiveSearchLine={isActiveSearchLine}
                        activeOccInLine={
                          isActiveSearchLine ? activeSearchMatch.occInLine : -1
                        }
                        searchNeedle={searchText.trim()}
                        fragments={highlightFragments}
                      />
                    </div>
                  )
                })}
              </div>
            </div>
          ) : (
            <div className={wrapLines ? undefined : 'min-w-max'}>
              {visibleLines.map((line, i) => {
                const lineNo = startLineIdx + i + 1
                const isHighlightedStmt =
                  activeStmtRange != null &&
                  lineNo >= activeStmtRange.startLine &&
                  lineNo <= activeStmtRange.endLine
                const isActiveSearchLine = activeSearchMatch?.line === lineNo
                return (
                  <div key={lineNo} data-line={lineNo}>
                    <CodeLineRow
                      lineNumber={lineNo}
                      lineText={line}
                      family={activeAnalysis.family}
                      lineState={lineStates[lineNo - 1]}
                      wrapLines={wrapLines}
                      isHighlightedStmt={isHighlightedStmt}
                      isActiveSearchLine={isActiveSearchLine}
                      activeOccInLine={
                        isActiveSearchLine ? activeSearchMatch.occInLine : -1
                      }
                      searchNeedle={searchText.trim()}
                      fragments={highlightFragments}
                    />
                  </div>
                )
              })}
              {isChunkedWrap && endLineIdx < lines.length && (
                <div className="flex items-center gap-3 border-t border-border/60 px-4 py-2.5 text-xs text-muted-foreground">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 text-xs"
                    onClick={() =>
                      setWrapVisibleLimit((n) => Math.min(lines.length, n + WRAP_CHUNK_SIZE))
                    }
                  >
                    {t('approvals.query.showMoreLines', {
                      count: Math.min(WRAP_CHUNK_SIZE, lines.length - endLineIdx),
                      remaining: lines.length - endLineIdx,
                    })}
                  </Button>
                  <button
                    type="button"
                    onClick={() => setWrapVisibleLimit(lines.length)}
                    className="cursor-pointer font-medium text-foreground underline underline-offset-2"
                  >
                    {t('approvals.query.showAllLines')}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
