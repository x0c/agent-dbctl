import { Button, Notice, PageHeader, Panel, toast } from '@x0c/ui'
import { PanelLeftClose, PanelLeftOpen, RefreshCw } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import {
  api,
  type ApprovalRecord,
  type DisplayCatalog,
  type GlobalSecurityConfig,
} from '../api'
import { useI18n } from '../lib/i18n'
import { ApprovalReviewCard } from './ApprovalReviewCard'
import { MetaBadge } from './MetaBadge'

export function ApprovalsTab({
  catalog,
  globalSecurity,
  deepLinkId,
  deepLinkToken,
  onToggleFreeze,
  onCountChange,
  canToggleFreeze = true,
}: {
  catalog: DisplayCatalog
  globalSecurity: GlobalSecurityConfig | null
  deepLinkId: string | null
  deepLinkToken: string | null
  onToggleFreeze: (next: boolean) => Promise<void>
  onCountChange: (pendingCount: number) => void
  canToggleFreeze?: boolean
}) {
  const { t } = useI18n()
  const [items, setItems] = useState<ApprovalRecord[]>([])
  const [filterStatus, setFilterStatus] = useState<'pending' | 'all'>('pending')
  const [selectedId, setSelectedId] = useState<string | null>(deepLinkId)
  const [noteById, setNoteById] = useState<Record<string, string>>({})
  const [submittingId, setSubmittingId] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [queueCollapsed, setQueueCollapsed] = useState(false)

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
      await load()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t('approvals.decisionFailed'))
    } finally {
      setSubmittingId(null)
    }
  }

  const showQueueRail = items.length > 1 && !queueCollapsed

  const stepSelected = (delta: -1 | 1) => {
    if (items.length <= 1 || selectedIndex < 0) return
    const nextIdx = (selectedIndex + delta + items.length) % items.length
    setSelectedId(items[nextIdx].id)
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
            {canToggleFreeze && (
              <Button size="sm" variant="outline" onClick={() => void onToggleFreeze(false)}>
                {t('approvals.disableFreeze')}
              </Button>
            )}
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
              ? 'grid min-w-0 grid-cols-1 gap-4 lg:grid-cols-[248px_minmax(0,1fr)] lg:items-start'
              : 'min-w-0'
          }
        >
          {showQueueRail && (
            <Panel title={t('approvals.queueTitle', { count: items.length })} flush className="overflow-hidden">
              <div className="divide-y divide-border lg:max-h-[calc(100dvh-220px)] lg:overflow-y-auto">
                {items.map((app) => {
                  const active = selected?.id === app.id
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
                        {app.status !== 'pending' && (
                          <span className="shrink-0 font-mono text-[11px]">{app.status}</span>
                        )}
                      </div>
                    </button>
                  )
                })}
              </div>
            </Panel>
          )}

          {selected && (
            <ApprovalReviewCard
              approval={selected}
              catalog={catalog}
              note={noteById[selected.id] ?? ''}
              onNoteChange={(val) =>
                setNoteById((prev) => ({ ...prev, [selected.id]: val }))
              }
              submitting={submittingId === selected.id}
              onDecision={(approve) => handleDecision(selected, approve)}
              pager={
                !showQueueRail && items.length > 1
                  ? {
                      current: selectedIndex + 1,
                      total: items.length,
                      onPrev: () => stepSelected(-1),
                      onNext: () => stepSelected(1),
                    }
                  : undefined
              }
            />
          )}
        </div>
      )}
    </div>
  )
}
