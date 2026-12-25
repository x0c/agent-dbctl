import { Button, Notice, Panel, toast } from '@x0c/ui'
import { ArrowUpRight, Languages } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  type ApprovalRecord,
  type DisplayCatalog,
  type GlobalSecurityConfig,
} from '../api'
import { useI18n } from '../lib/i18n'
import { ApprovalReviewCard } from './ApprovalReviewCard'

export function FocusedApprovalView({
  approvalId,
  approvalToken,
  catalog,
  globalSecurity,
  onToggleFreeze,
  onOpenConsole,
  canToggleFreeze = true,
  approvalOnly = false,
}: {
  approvalId: string
  approvalToken: string | null
  catalog: DisplayCatalog
  globalSecurity: GlobalSecurityConfig | null
  onToggleFreeze: (next: boolean) => Promise<void>
  onOpenConsole: () => void
  canToggleFreeze?: boolean
  approvalOnly?: boolean
}) {
  const { locale, setLocale, t } = useI18n()
  const [approval, setApproval] = useState<ApprovalRecord | null>(null)
  const [note, setNote] = useState('')
  const [loading, setLoading] = useState(true)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const loadGenRef = useRef(0)

  const load = useCallback(async () => {
    const gen = ++loadGenRef.current
    setError(null)
    try {
      const record = await api.getApproval(approvalId)
      if (gen !== loadGenRef.current) return
      setApproval(record)
    } catch (e) {
      if (gen !== loadGenRef.current) return
      setError(e instanceof Error ? e.message : t('approvals.loadFailed'))
    } finally {
      if (gen === loadGenRef.current) {
        setLoading(false)
      }
    }
  }, [approvalId, t])

  useEffect(() => {
    setLoading(true)
    void load()
  }, [load])

  useEffect(() => {
    return api.subscribeEvents(['approval_resolved', 'operation_updated'], () => {
      void load()
    })
  }, [load])

  const handleDecision = async (approve: boolean) => {
    if (!approval) return
    const trimmed = note.trim()
    if (!approve && !trimmed) {
      toast.error(t('approvals.noteRequiredToast'))
      return
    }
    setSubmitting(true)
    try {
      const token = approvalToken || undefined
      const updated = approve
        ? await api.approve(approval.id, { reviewer: 'local-human', note: trimmed, token })
        : await api.reject(approval.id, { reviewer: 'local-human', note: trimmed, token })
      setApproval(updated)
      toast.success(
        approve
          ? t('approvals.approvedToast', { target: approval.target_ref })
          : t('approvals.rejectedToast', { target: approval.target_ref }),
      )
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t('approvals.decisionFailed'))
    } finally {
      setSubmitting(false)
    }
  }

  if (loading && !approval) {
    return (
      <div className="flex h-svh w-full flex-col bg-background p-6 text-foreground" aria-busy="true">
        <div className="h-5 w-64 rounded bg-muted/60" />
        <div className="mt-2 h-4 w-96 max-w-full rounded bg-muted/50" />
        <div className="mt-4 flex-1 rounded-lg border border-border/60 bg-muted/25" />
      </div>
    )
  }

  if ((error && !approval) || !approval) {
    return (
      <div className="flex min-h-svh items-center justify-center bg-background p-6 text-foreground">
        <Panel flush className="mb-0 w-full max-w-md">
          <div className="space-y-4 p-6">
          {error ? (
            <Notice tone="error">{error}</Notice>
          ) : (
            <div className="text-sm text-muted-foreground">{t('approvals.focused.notFound')}</div>
          )}
          <div className="flex items-center gap-2">
            {error && (
              <Button type="button" size="sm" onClick={() => void load()}>
                {t('common.retry')}
              </Button>
            )}
            <Button type="button" size="sm" variant="outline" onClick={onOpenConsole}>
              {approvalOnly ? t('approvals.focused.backToQueue') : t('device.backToConsole')}
            </Button>
          </div>
          </div>
        </Panel>
      </div>
    )
  }

  return (
    <div className="flex h-svh w-full flex-col overflow-hidden bg-background text-foreground">
      {globalSecurity?.prod_read_only_freeze && (
        <div className="shrink-0 border-b border-border px-5 py-2">
          <Notice tone="warning">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>{t('approvals.freezeBanner')}</span>
              {canToggleFreeze && (
                <Button size="sm" variant="outline" onClick={() => void onToggleFreeze(false)}>
                  {t('approvals.disableFreeze')}
                </Button>
              )}
            </div>
          </Notice>
        </div>
      )}

      <ApprovalReviewCard
        approval={approval}
        catalog={catalog}
        note={note}
        onNoteChange={setNote}
        submitting={submitting}
        onDecision={handleDecision}
        fullViewport
        headerActions={
          <div className="flex items-center gap-0.5">
            <button
              type="button"
              className="cursor-pointer rounded p-1 text-muted-foreground/70 transition-colors hover:bg-muted/60 hover:text-foreground"
              title={t('common.langToggleTitle')}
              aria-label={t('common.langToggleTitle')}
              onClick={() => setLocale(locale === 'zh' ? 'en' : 'zh')}
            >
              <Languages className="size-3.5" />
            </button>
            <button
              type="button"
              className="inline-flex cursor-pointer items-center gap-0.5 rounded px-1.5 py-1 text-xs text-muted-foreground/75 transition-colors hover:bg-muted/60 hover:text-foreground"
              onClick={onOpenConsole}
            >
              <span>{approvalOnly ? t('approvals.focused.backToQueue') : t('approvals.focused.openConsole')}</span>
              <ArrowUpRight className="size-3" />
            </button>
          </div>
        }
        footerExtra={
          <Button type="button" size="sm" variant="outline" className="h-7 text-xs" onClick={onOpenConsole}>
            {approvalOnly ? t('approvals.focused.backToQueue') : t('device.backToConsole')}
          </Button>
        }
      />
    </div>
  )
}
