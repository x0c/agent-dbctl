import {
  Badge,
  Button,
  Dialog,
  DialogContent,
  DialogTitle,
  Input,
  LoadingButton,
  Notice,
  PageHeader,
  Panel,
  fmtDateTime,
  toast,
} from '@x0c/ui'
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Clock,
  Crosshair,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  ShieldAlert,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import {
  api,
  type ApprovalRecord,
  type DisplayCatalog,
  type GlobalSecurityConfig,
} from '../api'
import { resolveDisplayItem } from '../lib/catalog'
import { useI18n, type TranslationKey } from '../lib/i18n'
import { MetaBadge } from './MetaBadge'
import { QueryReviewViewer } from './QueryReviewViewer'

const KNOWN_TRIGGER_KEYS: Record<string, TranslationKey> = {
  multi_statement_requires_approval: 'approvals.trigger.multi_statement_requires_approval',
  safe_read_requires_approval: 'approvals.trigger.safe_read_requires_approval',
  high_cost_read: 'approvals.trigger.high_cost_read',
  write_operation: 'approvals.trigger.write_operation',
  ddl_operation: 'approvals.trigger.ddl_operation',
  admin_operation: 'approvals.trigger.admin_operation',
  unknown_syntax_fail_closed: 'approvals.trigger.unknown_syntax_fail_closed',
  preflight_full_scan: 'approvals.trigger.preflight_full_scan',
  prod_read_only_freeze: 'approvals.trigger.prod_read_only_freeze',
  recursive_cte: 'approvals.trigger.recursive_cte',
}

const RISK_REDUNDANT_TRIGGERS: Record<string, string> = {
  write: 'write_operation',
  ddl: 'ddl_operation',
  admin: 'admin_operation',
  high_cost_read: 'high_cost_read',
}

export function ApprovalsTab({
  catalog,
  globalSecurity,
  deepLinkId,
  deepLinkToken,
  onToggleFreeze,
  onCountChange,
}: {
  catalog: DisplayCatalog
  globalSecurity: GlobalSecurityConfig | null
  deepLinkId: string | null
  deepLinkToken: string | null
  onToggleFreeze: (next: boolean) => Promise<void>
  onCountChange: (pendingCount: number) => void
}) {
  const { locale, t } = useI18n()
  const [items, setItems] = useState<ApprovalRecord[]>([])
  const [filterStatus, setFilterStatus] = useState<'pending' | 'all'>('pending')
  const [selectedId, setSelectedId] = useState<string | null>(deepLinkId)
  const [noteById, setNoteById] = useState<Record<string, string>>({})
  const [submittingId, setSubmittingId] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [nowMs, setNowMs] = useState(() => Date.now())

  const [queueCollapsed, setQueueCollapsed] = useState(false)
  const [fullscreenOpen, setFullscreenOpen] = useState(false)
  const [planExpanded, setPlanExpanded] = useState(false)
  const [jumpTarget, setJumpTarget] = useState<{ fragment?: string; seq: number } | null>(null)

  const loadGenRef = useRef(0)

  const load = async () => {
    const gen = ++loadGenRef.current
    setLoading(true)
    setError(null)
    try {
      const res = await api.listApprovals(filterStatus === 'pending' ? 'pending' : undefined)
      if (gen !== loadGenRef.current) return
      const list = res.items ?? []
      setItems(list)
      if (filterStatus === 'pending') {
        onCountChange(list.length)
      } else {
        onCountChange(list.filter((x) => x.status === 'pending').length)
      }
      if (deepLinkId && list.some((x) => x.id === deepLinkId)) {
        setSelectedId(deepLinkId)
      } else if (list.length > 0 && (!selectedId || !list.some((x) => x.id === selectedId))) {
        setSelectedId(list[0].id)
      }
    } catch (e) {
      if (gen !== loadGenRef.current) return
      setError(e instanceof Error ? e.message : t('approvals.loadFailed'))
    } finally {
      if (gen === loadGenRef.current) {
        setLoading(false)
      }
    }
  }

  useEffect(() => {
    void load()
  }, [filterStatus, deepLinkId])

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])

  useEffect(() => {
    return api.subscribeEvents(['approval_created', 'approval_resolved', 'operation_updated'], () => {
      void load()
    })
  }, [filterStatus])

  const selectedIndex = useMemo(() => {
    if (items.length === 0) return -1
    const idx = items.findIndex((x) => x.id === selectedId)
    return idx >= 0 ? idx : 0
  }, [items, selectedId])

  const selected = selectedIndex >= 0 ? items[selectedIndex] : null

  useEffect(() => {
    setJumpTarget(null)
    setPlanExpanded(false)
  }, [selected?.id])

  const handleDecision = async (app: ApprovalRecord, approve: boolean) => {
    const note = (noteById[app.id] ?? '').trim()
    if (!approve && !note) {
      toast.error(t('approvals.noteRequiredToast'))
      return
    }
    setSubmittingId(app.id)
    try {
      const token = app.id === deepLinkId && deepLinkToken ? deepLinkToken : undefined
      if (approve) {
        await api.approve(app.id, { reviewer: 'local-human', note, token })
        toast.success(t('approvals.approvedToast', { target: app.target_ref }))
      } else {
        await api.reject(app.id, { reviewer: 'local-human', note, token })
        toast.success(t('approvals.rejectedToast', { target: app.target_ref }))
      }
      setFullscreenOpen(false)
      await load()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t('approvals.decisionFailed'))
    } finally {
      setSubmittingId(null)
    }
  }

  const remainingInfo = (expiresAt: string) => {
    const diff = Math.floor((new Date(expiresAt).getTime() - nowMs) / 1000)
    if (Number.isNaN(diff)) return { text: '—', urgent: false, expired: false }
    if (diff <= 0) return { text: t('approvals.expired'), urgent: true, expired: true }
    const m = Math.floor(diff / 60)
    const s = diff % 60
    const text =
      m > 0 ? t('approvals.durationMinSec', { m, s }) : t('approvals.durationSec', { s })
    return { text, urgent: diff <= 30, expired: false }
  }

  const formatTriggerReason = (raw: string): string => {
    const key = KNOWN_TRIGGER_KEYS[raw]
    if (key) return t(key)
    if (raw.startsWith('preflight_estimated_rows_exceeded')) {
      const m = raw.match(/\(([^)]+)\)/)
      return m
        ? `${t('approvals.trigger.preflight_full_scan')} (${m[1]})`
        : t('approvals.trigger.preflight_full_scan')
    }
    return raw
  }

  const actionableTriggers = useMemo(() => {
    if (!selected) return []
    const matchedRuleNames = new Set((selected.matched_rules ?? []).map((r) => r.rule_name))
    const redundantForRisk = RISK_REDUNDANT_TRIGGERS[selected.risk_level]
    return (selected.trigger_reasons ?? []).filter((r) => {
      if (r === redundantForRisk) return false
      if (r.startsWith('pattern_rule:') && matchedRuleNames.has(r.slice('pattern_rule:'.length))) {
        return false
      }
      if (
        r.startsWith('pattern_high_cost:') &&
        matchedRuleNames.has(r.slice('pattern_high_cost:'.length))
      ) {
        return false
      }
      return true
    })
  }, [selected])

  const highlightFragments = useMemo(
    () =>
      (selected?.matched_rules ?? [])
        .map((r) => r.matched_fragment ?? '')
        .filter((f) => f.trim().length > 0),
    [selected?.matched_rules],
  )

  const showQueueRail = items.length > 1 && !queueCollapsed

  const stepSelected = (delta: -1 | 1) => {
    if (items.length <= 1 || selectedIndex < 0) return
    const nextIdx = (selectedIndex + delta + items.length) % items.length
    setSelectedId(items[nextIdx].id)
  }

  const renderPreflight = (app: ApprovalRecord) => {
    const pf = app.preflight
    if (!pf) return null
    const hasWarnings = (pf.warnings?.length ?? 0) > 0
    const hasPlan = Boolean(pf.plan_summary?.trim())
    const isNotable = pf.full_scan || pf.estimated_rows > 0 || hasWarnings
    if (!isNotable && !hasPlan) return null

    return (
      <div className="border-b border-border bg-muted/20 px-5 py-2.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium text-muted-foreground">
              {t('approvals.preflightSummary', { format: pf.format || 'plan' })}
            </span>
            {pf.full_scan && (
              <span className="inline-flex items-center gap-1 rounded border border-[var(--warning)]/40 bg-[var(--warning)]/12 px-2 py-0.5 font-medium text-[var(--warning)]">
                <AlertTriangle className="size-3" />
                {t('approvals.preflightFullScan')}
              </span>
            )}
            {pf.estimated_rows > 0 && (
              <span className="font-mono text-muted-foreground tabular-nums">
                {t('approvals.preflightEstRows', {
                  count: pf.estimated_rows.toLocaleString(),
                })}
              </span>
            )}
          </div>
          {hasPlan && (
            <button
              type="button"
              onClick={() => setPlanExpanded((v) => !v)}
              className="inline-flex cursor-pointer items-center gap-1 font-medium text-muted-foreground hover:text-foreground"
            >
              <span>{t('approvals.preflightPlanToggle')}</span>
              <ChevronDown
                className={`size-3.5 transition-transform ${planExpanded ? 'rotate-180' : ''}`}
              />
            </button>
          )}
        </div>

        {hasWarnings && (
          <div className="mt-1.5 space-y-1 text-[var(--warning)]">
            {pf.warnings!.map((w, i) => (
              <div key={i}>{w}</div>
            ))}
          </div>
        )}

        {hasPlan && planExpanded && (
          <pre className="mt-2 max-h-40 overflow-auto rounded border border-border bg-background p-2.5 font-mono text-[11px] leading-relaxed text-muted-foreground whitespace-pre-wrap">
            {pf.plan_summary}
          </pre>
        )}
      </div>
    )
  }

  const renderDecisionBar = (app: ApprovalRecord) => {
    if (app.status === 'pending') {
      return (
        <div className="sticky bottom-0 z-10 rounded-b-lg border-t border-border bg-card/95 px-5 py-3 backdrop-blur-xs">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <Input
              aria-label={t('approvals.noteLabel')}
              placeholder={t('approvals.notePlaceholder')}
              value={noteById[app.id] ?? ''}
              onChange={(e) =>
                setNoteById((prev) => ({ ...prev, [app.id]: e.target.value }))
              }
              className="h-9 flex-1 text-sm"
            />
            <div className="flex shrink-0 items-center justify-end gap-2">
              <LoadingButton
                variant="outline"
                pending={submittingId === app.id}
                onClick={() => void handleDecision(app, false)}
                className="border-[var(--destructive)]/35 text-[var(--destructive)] hover:bg-[var(--destructive)]/10 hover:text-[var(--destructive)]"
              >
                <X className="size-4" />
                {t('approvals.reject')}
              </LoadingButton>
              <LoadingButton
                pending={submittingId === app.id}
                onClick={() => void handleDecision(app, true)}
              >
                <Check className="size-4" />
                {t('approvals.approveExecute')}
              </LoadingButton>
            </div>
          </div>
        </div>
      )
    }

    return (
      <div className="border-t border-border bg-muted/25 px-5 py-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="font-medium">
            {t('approvals.decisionLabel')}:{' '}
            <span className="font-mono uppercase">{app.status}</span>{' '}
            {t('approvals.decisionBy')}{' '}
            <span className="font-mono">{app.reviewer || 'system'}</span>
          </div>
          <span className="font-mono text-muted-foreground">
            {fmtDateTime(app.resolved_at_utc || app.created_at_utc)}
          </span>
        </div>
        {app.reviewer_note && (
          <div className="mt-1 text-muted-foreground">
            {t('approvals.reviewerNote', { note: app.reviewer_note })}
          </div>
        )}
      </div>
    )
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title={t('approvals.title')}
        actions={
          <div className="flex items-center gap-2">
            <div className="flex h-8 items-center rounded-md border border-border bg-card p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setFilterStatus('pending')}
                className={`h-full cursor-pointer rounded-sm px-2.5 font-medium transition-colors ${
                  filterStatus === 'pending'
                    ? 'bg-primary text-primary-foreground'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                {t('approvals.pending')}
              </button>
              <button
                type="button"
                onClick={() => setFilterStatus('all')}
                className={`h-full cursor-pointer rounded-sm px-2.5 font-medium transition-colors ${
                  filterStatus === 'all'
                    ? 'bg-primary text-primary-foreground'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                {t('approvals.all')}
              </button>
            </div>
            {items.length > 1 && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setQueueCollapsed((v) => !v)}
                aria-label={
                  queueCollapsed
                    ? t('approvals.showQueue', { count: items.length })
                    : t('approvals.hideQueue')
                }
              >
                {queueCollapsed ? (
                  <>
                    <PanelLeftOpen className="size-3.5" />
                    <span className="hidden sm:inline">
                      {t('approvals.showQueue', { count: items.length })}
                    </span>
                  </>
                ) : (
                  <>
                    <PanelLeftClose className="size-3.5" />
                    <span className="hidden sm:inline">{t('approvals.hideQueue')}</span>
                  </>
                )}
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
              <RefreshCw className={loading ? 'animate-spin' : undefined} />
              {t('common.refresh')}
            </Button>
          </div>
        }
      />

      {globalSecurity?.prod_read_only_freeze && (
        <Notice tone="warning">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>{t('approvals.freezeBanner')}</span>
            <Button size="sm" variant="outline" onClick={() => void onToggleFreeze(false)}>
              {t('approvals.disableFreeze')}
            </Button>
          </div>
        </Notice>
      )}

      {error && <Notice tone="error">{error}</Notice>}

      {items.length === 0 ? (
        <Panel>
          <div className="py-12 text-center text-sm text-muted-foreground">
            {filterStatus === 'pending' ? t('approvals.emptyPending') : t('approvals.emptyAll')}
          </div>
        </Panel>
      ) : (
        <div
          className={
            showQueueRail
              ? 'grid gap-4 lg:grid-cols-[248px_minmax(0,1fr)] lg:items-start'
              : 'block'
          }
        >
          {showQueueRail && (
            <Panel title={t('approvals.queueTitle', { count: items.length })} flush className="overflow-hidden">
              <div className="divide-y divide-border lg:max-h-[calc(100vh-220px)] lg:overflow-y-auto">
                {items.map((app) => {
                  const active = selected?.id === app.id
                  const rem = remainingInfo(app.expires_at_utc)
                  const preview = app.reason || app.query_text.replace(/\s+/g, ' ').trim()
                  return (
                    <button
                      key={app.id}
                      type="button"
                      onClick={() => setSelectedId(app.id)}
                      className={`relative flex h-16 w-full cursor-pointer flex-col justify-center gap-1 px-3.5 text-left transition-colors ${
                        active
                          ? 'bg-muted/75 before:absolute before:inset-y-2 before:left-0 before:w-0.5 before:rounded-full before:bg-primary'
                          : 'hover:bg-muted/40'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="min-w-0 truncate font-mono text-xs font-semibold text-foreground">
                          {app.target_ref}
                        </span>
                        <MetaBadge items={catalog.environments} code={app.environment_code} />
                      </div>
                      <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                        <span className="min-w-0 truncate">{preview}</span>
                        <span
                          className={`shrink-0 font-mono text-[11px] tabular-nums ${
                            app.status === 'pending' && rem.expired
                              ? 'text-[var(--destructive)]'
                              : app.status === 'pending' && rem.urgent
                                ? 'text-[var(--warning)]'
                                : ''
                          }`}
                        >
                          {app.status === 'pending' ? rem.text : app.status}
                        </span>
                      </div>
                    </button>
                  )
                })}
              </div>
            </Panel>
          )}

          {selected && (
            <Panel flush className="mb-0 overflow-x-clip overflow-y-visible">
              {/* Target, Status & Context Header */}
              <div className="rounded-t-lg border-b border-border px-5 py-4">
                <div className="flex flex-wrap items-start justify-between gap-2 sm:flex-nowrap">
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                    <span className="font-mono text-base font-semibold tracking-tight text-foreground">
                      {selected.target_ref}
                    </span>
                    <MetaBadge items={catalog.environments} code={selected.environment_code} />
                    <MetaBadge items={catalog.risk_levels} code={selected.risk_level} />
                    <span className="rounded border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                      {resolveDisplayItem(catalog.engines, selected.engine, locale).label}
                    </span>
                  </div>

                  <div className="flex shrink-0 items-center gap-2 pt-0.5">
                    {!showQueueRail && items.length > 1 && (
                      <div className="flex items-center gap-1 rounded-md border border-border bg-muted/30 px-1 py-0.5 text-xs">
                        <button
                          type="button"
                          onClick={() => stepSelected(-1)}
                          aria-label={t('approvals.prevItem')}
                          className="cursor-pointer rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
                        >
                          <ChevronLeft className="size-3.5" />
                        </button>
                        <span className="px-1 font-mono text-[11px] text-muted-foreground tabular-nums">
                          {selectedIndex + 1}/{items.length}
                        </span>
                        <button
                          type="button"
                          onClick={() => stepSelected(1)}
                          aria-label={t('approvals.nextItem')}
                          className="cursor-pointer rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
                        >
                          <ChevronRight className="size-3.5" />
                        </button>
                      </div>
                    )}
                    {(() => {
                      const rem = remainingInfo(selected.expires_at_utc)
                      return (
                        <div
                          className={`flex items-center gap-1.5 font-mono text-xs tabular-nums ${
                            selected.status === 'pending' && rem.expired
                              ? 'text-[var(--destructive)]'
                              : selected.status === 'pending' && rem.urgent
                                ? 'text-[var(--warning)]'
                                : 'text-muted-foreground'
                          }`}
                        >
                          <Clock className="size-3.5" />
                          {selected.status === 'pending'
                            ? rem.expired
                              ? rem.text
                              : t('approvals.expiresIn', { time: rem.text })
                            : fmtDateTime(selected.resolved_at_utc || selected.created_at_utc)}
                        </div>
                      )
                    })()}
                  </div>
                </div>

                {/* Reason */}
                <div className="mt-2.5 text-sm">
                  {selected.reason ? (
                    <span className="text-foreground">{selected.reason}</span>
                  ) : (
                    <span className="text-muted-foreground">{t('approvals.noReason')}</span>
                  )}
                </div>

                {/* Quiet inline context metadata */}
                <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                  <span>
                    {t('approvals.actor')}:{' '}
                    <span className="font-mono text-foreground/85">{selected.actor}</span>
                  </span>
                  {selected.system_slug &&
                    !selected.target_ref.startsWith(`${selected.system_slug}/`) && (
                      <span>
                        {t('approvals.systemLabel')}:{' '}
                        <span className="font-mono">{selected.system_slug}</span>
                      </span>
                    )}
                  {selected.workspace_cwd && (
                    <span className="truncate font-mono" title={selected.workspace_cwd}>
                      {selected.workspace_cwd.replace(/^\/Users\/[^/]+/, '~')}
                    </span>
                  )}
                  {selected.provider && selected.provider !== 'local-web' && (
                    <span className="font-mono">{selected.provider}</span>
                  )}
                  <span className="font-mono text-muted-foreground/70">{selected.id}</span>
                </div>

                {actionableTriggers.length > 0 && (
                  <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                    {actionableTriggers.map((r) => (
                      <Badge key={r} variant="outline" className="text-[11px] font-normal">
                        <ShieldAlert className="mr-1 size-3 text-[var(--warning)]" />
                        {formatTriggerReason(r)}
                      </Badge>
                    ))}
                  </div>
                )}
              </div>

              {/* High-Risk Matched Rules */}
              {(selected.matched_rules ?? []).length > 0 && (
                <div className="divide-y divide-border/60 border-b border-border border-l-2 border-l-[var(--warning)] bg-[var(--warning)]/[0.07]">
                  {selected.matched_rules!.map((mr) => (
                    <div
                      key={`${mr.rule_id}-${mr.rule_name}`}
                      className="flex flex-wrap items-start justify-between gap-2 px-5 py-2.5 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5 font-semibold text-foreground">
                          <ShieldAlert className="size-3.5 shrink-0 text-[var(--warning)]" />
                          <span>{mr.confirm_title || mr.rule_name}</span>
                        </div>
                        {mr.confirm_message && (
                          <div className="mt-0.5 text-muted-foreground">{mr.confirm_message}</div>
                        )}
                      </div>
                      {mr.matched_fragment && (
                        <button
                          type="button"
                          onClick={() =>
                            setJumpTarget((prev) => ({
                              fragment: mr.matched_fragment,
                              seq: (prev?.seq ?? 0) + 1,
                            }))
                          }
                          className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded border border-[var(--warning)]/40 bg-background px-2 py-0.5 font-mono text-[11px] text-foreground hover:bg-muted"
                          title={t('approvals.locateFragment')}
                        >
                          <Crosshair className="size-3 text-[var(--warning)]" />
                          <span className="max-w-[180px] truncate">{mr.matched_fragment}</span>
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {/* Preflight EXPLAIN (only when notable or plan exists) */}
              {renderPreflight(selected)}

              {/* Large SQL / Query Review Workbench */}
              <QueryReviewViewer
                queryText={selected.query_text}
                engine={selected.engine}
                highlightFragments={highlightFragments}
                jumpTarget={jumpTarget}
                onOpenFullscreen={() => setFullscreenOpen(true)}
              />

              {/* Sticky Decision Footer */}
              {renderDecisionBar(selected)}
            </Panel>
          )}
        </div>
      )}

      {/* Fullscreen Large-SQL Review Dialog */}
      {selected && (
        <Dialog open={fullscreenOpen} onOpenChange={setFullscreenOpen}>
          <DialogContent className="flex h-[90vh] w-[min(96vw,1440px)] flex-col gap-0 overflow-hidden p-0 sm:max-w-[min(96vw,1440px)]">
            <div className="border-b border-border px-5 py-3.5 pr-12">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <DialogTitle className="font-mono text-base font-semibold tracking-tight">
                    {selected.target_ref}
                  </DialogTitle>
                  <MetaBadge items={catalog.environments} code={selected.environment_code} />
                  <MetaBadge items={catalog.risk_levels} code={selected.risk_level} />
                  <span className="rounded border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                    {resolveDisplayItem(catalog.engines, selected.engine, locale).label}
                  </span>
                </div>
                {(() => {
                  const rem = remainingInfo(selected.expires_at_utc)
                  return (
                    <div
                      className={`flex items-center gap-1.5 font-mono text-xs tabular-nums ${
                        selected.status === 'pending' && rem.expired
                          ? 'text-[var(--destructive)]'
                          : selected.status === 'pending' && rem.urgent
                            ? 'text-[var(--warning)]'
                            : 'text-muted-foreground'
                      }`}
                    >
                      <Clock className="size-3.5" />
                      {selected.status === 'pending'
                        ? rem.expired
                          ? rem.text
                          : t('approvals.expiresIn', { time: rem.text })
                        : fmtDateTime(selected.resolved_at_utc || selected.created_at_utc)}
                    </div>
                  )
                })()}
              </div>
              {selected.reason && (
                <div className="mt-1.5 truncate text-sm text-muted-foreground" title={selected.reason}>
                  {selected.reason}
                </div>
              )}
            </div>

            <QueryReviewViewer
              queryText={selected.query_text}
              engine={selected.engine}
              highlightFragments={highlightFragments}
              jumpTarget={jumpTarget}
              isFullscreen
            />

            {renderDecisionBar(selected)}
          </DialogContent>
        </Dialog>
      )}
    </div>
  )
}
