import {
  Dialog,
  DialogContent,
  DialogTitle,
  Input,
  LoadingButton,
  Panel,
  fmtDateTime,
} from '@x0c/ui'
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  ShieldAlert,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { type ApprovalRecord, type DisplayCatalog } from '../api'
import { resolveDisplayItem } from '../lib/catalog'
import { useI18n, type TranslationKey } from '../lib/i18n'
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

const NON_SQL_ENGINES = new Set(['mongodb', 'mongo', 'redis', 'valkey', 'elasticsearch', 'opensearch', 'easysearch'])

const STATUS_LABEL_KEYS: Record<string, TranslationKey> = {
  pending: 'approvals.status.pending',
  approved: 'approvals.status.approved',
  rejected: 'approvals.status.rejected',
  expired: 'approvals.status.expired',
  cancelled: 'approvals.status.cancelled',
}

function formatReviewer(raw: string | undefined, systemLabel: string): string {
  const s = (raw ?? '').trim()
  if (!s || s === 'system') return systemLabel
  if (s.startsWith('user:')) return s.slice('user:'.length)
  return s
}

function formatRemainingTime(
  expiresAtUTC: string,
  nowMs: number,
  t: (key: TranslationKey, vars?: Record<string, string | number>) => string,
): { label: string; urgent: boolean; expired: boolean } | null {
  const expMs = Date.parse(expiresAtUTC)
  if (!Number.isFinite(expMs)) return null
  const diffSec = Math.floor((expMs - nowMs) / 1000)
  if (diffSec <= 0) {
    return { label: t('approvals.expired'), urgent: true, expired: true }
  }
  const m = Math.floor(diffSec / 60)
  const s = diffSec % 60
  const timeStr =
    m > 0
      ? t('approvals.durationMinSec', { m, s })
      : t('approvals.durationSec', { s })
  return {
    label: t('approvals.expiresIn', { time: timeStr }),
    urgent: diffSec <= 60,
    expired: false,
  }
}

function statusToneClass(status: string): string {
  switch (status) {
    case 'approved':
      return 'text-[var(--success)]'
    case 'rejected':
    case 'expired':
      return 'text-[var(--destructive)]'
    default:
      return 'text-muted-foreground'
  }
}

export function ApprovalReviewCard({
  approval,
  catalog,
  note,
  onNoteChange,
  submitting,
  onDecision,
  pager,
  viewportClassName,
  fullViewport = false,
  headerActions,
  footerExtra,
}: {
  approval: ApprovalRecord
  catalog: DisplayCatalog
  note: string
  onNoteChange: (val: string) => void
  submitting: boolean
  onDecision: (approve: boolean) => Promise<void>
  pager?: {
    current: number
    total: number
    onPrev: () => void
    onNext: () => void
  }
  viewportClassName?: string
  fullViewport?: boolean
  headerActions?: ReactNode
  footerExtra?: ReactNode
}) {
  const { locale, t } = useI18n()
  const [fullscreenOpen, setFullscreenOpen] = useState(false)
  const [detailsOpen, setDetailsOpen] = useState(false)
  const [preflightOpen, setPreflightOpen] = useState(false)
  const [jumpTarget, setJumpTarget] = useState<{ fragment?: string; seq: number } | null>(null)
  const [nowMs, setNowMs] = useState(() => Date.now())

  useEffect(() => {
    setJumpTarget(null)
    setDetailsOpen(false)
    setPreflightOpen(false)
  }, [approval.id])

  useEffect(() => {
    if (approval.status !== 'pending') return
    setNowMs(Date.now())
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [approval.id, approval.status, approval.expires_at_utc])

  const envMeta = resolveDisplayItem(catalog.environments, approval.environment_code, locale)
  const riskMeta = resolveDisplayItem(catalog.risk_levels, approval.risk_level, locale)
  const fullEngineLabel = resolveDisplayItem(catalog.engines, approval.engine, locale).label
  const showEngineInline = NON_SQL_ENGINES.has((approval.engine || '').toLowerCase())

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

  const triggerLabels = useMemo(
    () => (approval.trigger_reasons ?? []).map(formatTriggerReason),
    [approval.trigger_reasons, locale],
  )

  const countdown = useMemo(
    () => (approval.status === 'pending' ? formatRemainingTime(approval.expires_at_utc, nowMs, t) : null),
    [approval.status, approval.expires_at_utc, nowMs, t],
  )

  const highlightFragments = useMemo(
    () =>
      (approval.matched_rules ?? [])
        .map((r) => r.matched_fragment ?? '')
        .filter((f) => f.trim().length > 0),
    [approval.matched_rules],
  )

  const handleAction = async (approve: boolean) => {
    await onDecision(approve)
    setFullscreenOpen(false)
  }

  const renderMetaLine = () => (
    <div className="mt-1 flex items-center justify-between gap-2 text-xs text-muted-foreground">
      <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
        <span className="inline-flex items-center gap-1.5 font-medium text-foreground/85">
          <span
            className="size-1.5 shrink-0 rounded-full"
            style={{ backgroundColor: envMeta.color }}
            aria-hidden="true"
          />
          <span>{envMeta.label}</span>
        </span>
        <span className="text-border" aria-hidden="true">·</span>
        <span className="font-medium" style={{ color: riskMeta.color }}>
          {riskMeta.label}
        </span>
        {showEngineInline && (
          <>
            <span className="text-border" aria-hidden="true">·</span>
            <span className="font-mono">{fullEngineLabel}</span>
          </>
        )}
        {countdown && (
          <>
            <span className="text-border" aria-hidden="true">·</span>
            <span
              className={`font-mono tabular-nums ${
                countdown.urgent ? 'font-medium text-[var(--warning)]' : 'text-muted-foreground'
              }`}
            >
              {countdown.label}
            </span>
          </>
        )}
      </div>
      <button
        type="button"
        onClick={() => setDetailsOpen((v) => !v)}
        aria-expanded={detailsOpen}
        className="inline-flex shrink-0 cursor-pointer items-center gap-0.5 rounded px-1.5 py-0.5 text-[11px] text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground"
      >
        <span>{t('approvals.preflightDetails')}</span>
        <ChevronDown
          className={`size-3 transition-transform ${detailsOpen ? 'rotate-180' : ''}`}
        />
      </button>
    </div>
  )

  const renderRequestDetailsDrawer = () => {
    if (!detailsOpen) return null
    return (
      <div className="mt-2.5 grid grid-cols-1 gap-x-4 gap-y-1.5 rounded-md border border-border/70 bg-muted/20 px-3 py-2 text-xs sm:grid-cols-2">
        <div className="flex items-baseline gap-1.5">
          <span className="shrink-0 text-muted-foreground">{t('approvals.actor')}:</span>
          <span className="min-w-0 truncate font-mono text-foreground/85" title={approval.actor}>
            {approval.actor}
          </span>
        </div>
        <div className="flex items-baseline gap-1.5">
          <span className="shrink-0 text-muted-foreground">{t('catalog.col.engine')}:</span>
          <span className="font-mono text-foreground/85">{fullEngineLabel}</span>
        </div>
        {approval.workspace_cwd && (
          <div className="flex items-baseline gap-1.5 sm:col-span-2">
            <span className="shrink-0 text-muted-foreground">{t('approvals.workspace')}:</span>
            <span className="min-w-0 truncate font-mono text-foreground/85" title={approval.workspace_cwd}>
              {approval.workspace_cwd.replace(/^\/Users\/[^/]+/, '~')}
            </span>
          </div>
        )}
        {triggerLabels.length > 0 && (
          <div className="flex items-baseline gap-1.5 sm:col-span-2">
            <span className="shrink-0 text-muted-foreground">{t('approvals.triggerLabel')}:</span>
            <span className="text-foreground/85">{triggerLabels.join(' · ')}</span>
          </div>
        )}
        <div className="flex items-baseline gap-1.5">
          <span className="shrink-0 text-muted-foreground">{t('approvals.submittedAt')}:</span>
          <span className="font-mono tabular-nums text-foreground/85">
            {fmtDateTime(approval.created_at_utc, locale)}
          </span>
        </div>
        <div className="flex items-baseline gap-1.5">
          <span className="shrink-0 text-muted-foreground">ID:</span>
          <span className="min-w-0 truncate font-mono text-muted-foreground" title={approval.id}>
            {approval.id}
          </span>
        </div>
      </div>
    )
  }

  const renderPreflight = () => {
    const pf = approval.preflight
    if (!pf) return null
    const warnings = pf.warnings ?? []
    const hasWarnings = warnings.length > 0
    const hasPlan = Boolean(pf.plan_summary?.trim())
    const isNotable = pf.full_scan || pf.estimated_rows > 0 || hasWarnings
    if (!isNotable) return null

    const hasDetails = hasPlan || hasWarnings
    const summaryParts: string[] = []
    if (pf.full_scan) summaryParts.push(t('approvals.preflightFullScan'))
    if (pf.estimated_rows > 0) {
      summaryParts.push(t('approvals.preflightEstRows', { count: pf.estimated_rows.toLocaleString() }))
    }
    if (summaryParts.length === 0 && hasWarnings) {
      summaryParts.push(t('approvals.preflightNotice'))
    }

    return (
      <div className="shrink-0 border-b border-border/80 bg-muted/15 px-4 py-2 text-xs sm:px-5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-1.5 text-muted-foreground">
            {(pf.full_scan || hasWarnings) && (
              <AlertTriangle className="size-3.5 shrink-0 text-[var(--warning)]" />
            )}
            <span className="truncate">{summaryParts.join(' · ')}</span>
          </div>
          {hasDetails && (
            <button
              type="button"
              onClick={() => setPreflightOpen((v) => !v)}
              className="inline-flex shrink-0 cursor-pointer items-center gap-0.5 text-muted-foreground hover:text-foreground"
            >
              <span>{t('approvals.preflightDetails')}</span>
              <ChevronDown
                className={`size-3.5 transition-transform ${preflightOpen ? 'rotate-180' : ''}`}
              />
            </button>
          )}
        </div>

        {preflightOpen && (
          <div className="mt-2 space-y-1.5">
            {hasWarnings && (
              <div className="rounded border border-border bg-background/80 p-2 font-mono text-[11px] leading-relaxed text-[var(--warning)] break-words">
                {warnings.map((w, i) => (
                  <div key={i}>{w}</div>
                ))}
              </div>
            )}
            {hasPlan && (
              <pre className="max-h-36 overflow-auto rounded border border-border bg-background/80 p-2 font-mono text-[11px] leading-relaxed text-muted-foreground whitespace-pre-wrap">
                {pf.plan_summary}
              </pre>
            )}
          </div>
        )}
      </div>
    )
  }

  const matchedRulesSection = (approval.matched_rules ?? []).length > 0 && (
    <div className="shrink-0 divide-y divide-border/60 border-b border-border/80 bg-[var(--warning)]/[0.06]">
      {approval.matched_rules!.map((mr) => (
        <div
          key={`${mr.rule_id}-${mr.rule_name}`}
          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-xs sm:px-5"
        >
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5 font-medium text-foreground">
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
              className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded border border-border bg-background px-2 py-0.5 font-mono text-[11px] text-foreground hover:bg-muted"
              title={t('approvals.locateFragment')}
            >
              <Crosshair className="size-3 text-[var(--warning)]" />
              <span className="max-w-[160px] truncate">{mr.matched_fragment}</span>
            </button>
          )}
        </div>
      ))}
    </div>
  )

  const renderDecisionBar = () => {
    if (approval.status === 'pending') {
      return (
        <div
          className={
            fullViewport
              ? 'shrink-0 border-t border-border bg-card px-4 pt-3 pb-[max(0.75rem,env(safe-area-inset-bottom))] sm:px-5'
              : 'sticky bottom-0 z-10 rounded-b-lg border-t border-border bg-card/95 px-4 py-3 backdrop-blur-xs sm:px-5'
          }
        >
          <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
            <Input
              aria-label={t('approvals.noteLabel')}
              placeholder={t('approvals.noteShortPlaceholder')}
              value={note}
              onChange={(e) => onNoteChange(e.target.value)}
              className="h-9 flex-1 text-sm"
            />
            <div className="grid shrink-0 grid-cols-2 gap-2 sm:flex sm:items-center">
              <LoadingButton
                variant="outline"
                pending={submitting}
                disabled={Boolean(countdown?.expired)}
                onClick={() => void handleAction(false)}
                className="border-[var(--destructive)]/35 text-[var(--destructive)] hover:bg-[var(--destructive)]/10 hover:text-[var(--destructive)]"
              >
                <X className="size-4" />
                {t('approvals.reject')}
              </LoadingButton>
              <LoadingButton
                pending={submitting}
                disabled={Boolean(countdown?.expired)}
                onClick={() => void handleAction(true)}
              >
                <Check className="size-4" />
                {t('approvals.approveExecute')}
              </LoadingButton>
            </div>
          </div>
        </div>
      )
    }

    const statusKey = STATUS_LABEL_KEYS[approval.status]
    const statusLabel = statusKey ? t(statusKey) : approval.status
    const reviewer = formatReviewer(approval.reviewer, t('approvals.systemActor'))
    const when = fmtDateTime(approval.resolved_at_utc || approval.created_at_utc)

    return (
      <div
        className={
          fullViewport
            ? 'shrink-0 border-t border-border bg-card/60 px-4 pt-2.5 pb-[max(0.75rem,env(safe-area-inset-bottom))] text-xs sm:px-5'
            : 'rounded-b-lg border-t border-border bg-muted/20 px-4 py-2.5 text-xs sm:px-5'
        }
      >
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
            <span className={`font-medium ${statusToneClass(approval.status)}`}>{statusLabel}</span>
            <span className="text-border" aria-hidden="true">·</span>
            <span className="truncate font-mono text-muted-foreground">{reviewer}</span>
            <span className="text-border" aria-hidden="true">·</span>
            <span className="font-mono text-muted-foreground tabular-nums">{when}</span>
          </div>
          {footerExtra}
        </div>
        {approval.reviewer_note && (
          <div className="mt-1 text-muted-foreground">
            {t('approvals.reviewerNote', { note: approval.reviewer_note })}
          </div>
        )}
      </div>
    )
  }

  if (fullViewport) {
    return (
      <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-background">
        <div className="shrink-0 border-b border-border bg-card/50 px-4 py-3 sm:px-5">
          <div className="flex items-center justify-between gap-3">
            <span className="min-w-0 truncate font-mono text-[15px] font-semibold tracking-tight text-foreground">
              {approval.target_ref}
            </span>
            {headerActions}
          </div>
          {renderMetaLine()}
          {approval.reason && (
            <p className="mt-2 text-sm leading-relaxed text-foreground/90 break-words">
              {approval.reason}
            </p>
          )}
          {renderRequestDetailsDrawer()}
        </div>

        {matchedRulesSection}
        {renderPreflight()}

        <QueryReviewViewer
          queryText={approval.query_text}
          engine={approval.engine}
          highlightFragments={highlightFragments}
          jumpTarget={jumpTarget}
          isFullscreen
        />

        {renderDecisionBar()}
      </div>
    )
  }

  return (
    <>
      <Panel flush className="mb-0 overflow-x-clip overflow-y-visible">
        <div className="rounded-t-lg border-b border-border px-4 py-3.5 sm:px-5">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0 flex-1">
              <div className="truncate font-mono text-[15px] font-semibold tracking-tight text-foreground">
                {approval.target_ref}
              </div>
              {renderMetaLine()}
            </div>

            {pager && pager.total > 1 && (
              <div className="flex shrink-0 items-center gap-1 rounded-md border border-border bg-muted/30 px-1 py-0.5 text-xs">
                <button
                  type="button"
                  onClick={pager.onPrev}
                  aria-label={t('approvals.prevItem')}
                  className="cursor-pointer rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
                >
                  <ChevronLeft className="size-3.5" />
                </button>
                <span className="px-1 font-mono text-[11px] text-muted-foreground tabular-nums">
                  {pager.current}/{pager.total}
                </span>
                <button
                  type="button"
                  onClick={pager.onNext}
                  aria-label={t('approvals.nextItem')}
                  className="cursor-pointer rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
                >
                  <ChevronRight className="size-3.5" />
                </button>
              </div>
            )}
          </div>

          {approval.reason && (
            <p className="mt-2 text-sm leading-relaxed text-foreground/90 break-words">
              {approval.reason}
            </p>
          )}
          {renderRequestDetailsDrawer()}
        </div>

        {matchedRulesSection}
        {renderPreflight()}

        <QueryReviewViewer
          queryText={approval.query_text}
          engine={approval.engine}
          highlightFragments={highlightFragments}
          jumpTarget={jumpTarget}
          onOpenFullscreen={() => setFullscreenOpen(true)}
          viewportClassName={viewportClassName}
        />

        {renderDecisionBar()}
      </Panel>

      <Dialog open={fullscreenOpen} onOpenChange={setFullscreenOpen}>
        <DialogContent className="flex h-[90vh] w-[min(96vw,1440px)] flex-col gap-0 overflow-hidden p-0 sm:max-w-[min(96vw,1440px)]">
          <div className="border-b border-border px-5 py-3.5 pr-12">
            <DialogTitle className="font-mono text-base font-semibold tracking-tight">
              {approval.target_ref}
            </DialogTitle>
            {renderMetaLine()}
            {approval.reason && (
              <p className="mt-2 text-sm leading-relaxed text-foreground/90 break-words">
                {approval.reason}
              </p>
            )}
          </div>

          <QueryReviewViewer
            queryText={approval.query_text}
            engine={approval.engine}
            highlightFragments={highlightFragments}
            jumpTarget={jumpTarget}
            isFullscreen
          />

          {renderDecisionBar()}
        </DialogContent>
      </Dialog>
    </>
  )
}
