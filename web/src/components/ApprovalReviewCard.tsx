import {
  Badge,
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
  Clock,
  Crosshair,
  ShieldAlert,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { type ApprovalRecord, type DisplayCatalog } from '../api'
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
  const [planExpanded, setPlanExpanded] = useState(false)
  const [jumpTarget, setJumpTarget] = useState<{ fragment?: string; seq: number } | null>(null)

  useEffect(() => {
    setJumpTarget(null)
    setPlanExpanded(false)
  }, [approval.id])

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
    const matchedRuleNames = new Set((approval.matched_rules ?? []).map((r) => r.rule_name))
    const redundantForRisk = RISK_REDUNDANT_TRIGGERS[approval.risk_level]
    return (approval.trigger_reasons ?? []).filter((r) => {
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
  }, [approval])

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

  const resolvedTimestamp =
    approval.status !== 'pending' ? (
      <div className="flex items-center gap-1.5 font-mono text-xs text-muted-foreground tabular-nums">
        <Clock className="size-3.5" />
        {fmtDateTime(approval.resolved_at_utc || approval.created_at_utc)}
      </div>
    ) : null

  const renderPreflight = () => {
    const pf = approval.preflight
    if (!pf) return null
    const hasWarnings = (pf.warnings?.length ?? 0) > 0
    const hasPlan = Boolean(pf.plan_summary?.trim())
    const isNotable = pf.full_scan || pf.estimated_rows > 0 || hasWarnings
    if (!isNotable && !hasPlan) return null

    return (
      <div className="shrink-0 border-b border-border bg-muted/20 px-5 py-2.5 text-xs">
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

  const renderDecisionBar = () => {
    if (approval.status === 'pending') {
      return (
        <div
          className={
            fullViewport
              ? 'shrink-0 border-t border-border bg-card px-5 py-3'
              : 'sticky bottom-0 z-10 rounded-b-lg border-t border-border bg-card/95 px-5 py-3 backdrop-blur-xs'
          }
        >
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <Input
              aria-label={t('approvals.noteLabel')}
              placeholder={t('approvals.notePlaceholder')}
              value={note}
              onChange={(e) => onNoteChange(e.target.value)}
              className="h-9 flex-1 text-sm"
            />
            <div className="flex shrink-0 items-center justify-end gap-2">
              <LoadingButton
                variant="outline"
                pending={submitting}
                onClick={() => void handleAction(false)}
                className="border-[var(--destructive)]/35 text-[var(--destructive)] hover:bg-[var(--destructive)]/10 hover:text-[var(--destructive)]"
              >
                <X className="size-4" />
                {t('approvals.reject')}
              </LoadingButton>
              <LoadingButton
                pending={submitting}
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

    return (
      <div
        className={
          fullViewport
            ? 'shrink-0 border-t border-border bg-muted/25 px-5 py-3 text-xs'
            : 'rounded-b-lg border-t border-border bg-muted/25 px-5 py-3 text-xs'
        }
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <div className="font-medium">
              {t('approvals.decisionLabel')}:{' '}
              <span className="font-mono uppercase">{approval.status}</span>{' '}
              {t('approvals.decisionBy')}{' '}
              <span className="font-mono">{approval.reviewer || 'system'}</span>
            </div>
            {approval.reviewer_note && (
              <span className="text-muted-foreground">
                {t('approvals.reviewerNote', { note: approval.reviewer_note })}
              </span>
            )}
          </div>
          <div className="flex items-center gap-3">
            <span className="font-mono text-muted-foreground">
              {fmtDateTime(approval.resolved_at_utc || approval.created_at_utc)}
            </span>
            {footerExtra}
          </div>
        </div>
      </div>
    )
  }

  const matchedRulesSection = (approval.matched_rules ?? []).length > 0 && (
    <div className="shrink-0 divide-y divide-border/60 border-b border-border border-l-2 border-l-[var(--warning)] bg-[var(--warning)]/[0.07]">
      {approval.matched_rules!.map((mr) => (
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
  )

  if (fullViewport) {
    return (
      <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-background">
        {/* Clean full-viewport header matching the expanded review dialog */}
        <div className="shrink-0 border-b border-border bg-card px-5 py-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-base font-semibold tracking-tight text-foreground">
                {approval.target_ref}
              </span>
              <MetaBadge items={catalog.environments} code={approval.environment_code} />
              <MetaBadge items={catalog.risk_levels} code={approval.risk_level} />
              <span className="rounded border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                {resolveDisplayItem(catalog.engines, approval.engine, locale).label}
              </span>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              {resolvedTimestamp}
              {headerActions}
            </div>
          </div>
          {approval.reason && (
            <div
              className="mt-1.5 truncate text-sm text-muted-foreground"
              title={approval.reason}
            >
              {approval.reason}
            </div>
          )}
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
        {/* Target, Status & Context Header */}
        <div className="rounded-t-lg border-b border-border px-5 py-4">
          <div className="flex flex-wrap items-start justify-between gap-2 sm:flex-nowrap">
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
              <span className="font-mono text-base font-semibold tracking-tight text-foreground">
                {approval.target_ref}
              </span>
              <MetaBadge items={catalog.environments} code={approval.environment_code} />
              <MetaBadge items={catalog.risk_levels} code={approval.risk_level} />
              <span className="rounded border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                {resolveDisplayItem(catalog.engines, approval.engine, locale).label}
              </span>
            </div>

            <div className="flex shrink-0 items-center gap-2 pt-0.5">
              {pager && pager.total > 1 && (
                <div className="flex items-center gap-1 rounded-md border border-border bg-muted/30 px-1 py-0.5 text-xs">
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
              {resolvedTimestamp}
            </div>
          </div>

          {/* Reason */}
          <div className="mt-2.5 text-sm">
            {approval.reason ? (
              <span className="text-foreground">{approval.reason}</span>
            ) : (
              <span className="text-muted-foreground">{t('approvals.noReason')}</span>
            )}
          </div>

          {/* Quiet inline context metadata */}
          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
            <span>
              {t('approvals.actor')}:{' '}
              <span className="font-mono text-foreground/85">{approval.actor}</span>
            </span>
            {approval.system_slug &&
              !approval.target_ref.startsWith(`${approval.system_slug}/`) && (
                <span>
                  {t('approvals.systemLabel')}:{' '}
                  <span className="font-mono">{approval.system_slug}</span>
                </span>
              )}
            {approval.workspace_cwd && (
              <span className="truncate font-mono" title={approval.workspace_cwd}>
                {approval.workspace_cwd.replace(/^\/Users\/[^/]+/, '~')}
              </span>
            )}
            {approval.provider && approval.provider !== 'local-web' && (
              <span className="font-mono">{approval.provider}</span>
            )}
            <span className="font-mono text-muted-foreground/70">{approval.id}</span>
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

        {matchedRulesSection}
        {renderPreflight()}

        {/* Large SQL / Query Review Workbench */}
        <QueryReviewViewer
          queryText={approval.query_text}
          engine={approval.engine}
          highlightFragments={highlightFragments}
          jumpTarget={jumpTarget}
          onOpenFullscreen={() => setFullscreenOpen(true)}
          viewportClassName={viewportClassName}
        />

        {/* Sticky Decision Footer */}
        {renderDecisionBar()}
      </Panel>

      {/* Fullscreen Large-SQL Review Dialog */}
      <Dialog open={fullscreenOpen} onOpenChange={setFullscreenOpen}>
        <DialogContent className="flex h-[90vh] w-[min(96vw,1440px)] flex-col gap-0 overflow-hidden p-0 sm:max-w-[min(96vw,1440px)]">
          <div className="border-b border-border px-5 py-3.5 pr-12">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <DialogTitle className="font-mono text-base font-semibold tracking-tight">
                  {approval.target_ref}
                </DialogTitle>
                <MetaBadge items={catalog.environments} code={approval.environment_code} />
                <MetaBadge items={catalog.risk_levels} code={approval.risk_level} />
                <span className="rounded border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                  {resolveDisplayItem(catalog.engines, approval.engine, locale).label}
                </span>
              </div>
              {resolvedTimestamp}
            </div>
            {approval.reason && (
              <div
                className="mt-1.5 truncate text-sm text-muted-foreground"
                title={approval.reason}
              >
                {approval.reason}
              </div>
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
