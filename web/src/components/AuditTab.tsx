import {
  Badge,
  Button,
  type ColumnDef,
  DataTable,
  DetailSheet,
  FilterSelect,
  LoadingButton,
  Notice,
  PageHeader,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  fmtDateTime,
  toast,
} from '@x0c/ui'
import { RefreshCw, ShieldCheck } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import {
  api,
  type AuditEntry,
  type AuditVerifyResult,
  type DisplayCatalog,
  type OperationRecord,
} from '../api'
import { resolveDisplayItem } from '../lib/catalog'
import { useI18n, useTablePaginationLabels } from '../lib/i18n'
import { MetaBadge } from './MetaBadge'

export function AuditTab({ catalog }: { catalog: DisplayCatalog }) {
  const { locale, t } = useI18n()
  const paginationLabels = useTablePaginationLabels()
  const [view, setView] = useState<'operations' | 'chain'>('operations')
  const [ops, setOps] = useState<OperationRecord[]>([])
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([])
  const [verifyRes, setVerifyRes] = useState<AuditVerifyResult | null>(null)
  const [verifying, setVerifying] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const [search, setSearch] = useState('')
  const [envFilter, setEnvFilter] = useState('__all')
  const [statusFilter, setStatusFilter] = useState('__all')
  const [chainActionFilter, setChainActionFilter] = useState('__all')
  const [selectedOp, setSelectedOp] = useState<OperationRecord | null>(null)

  const load = async (overrides?: { search?: string; env?: string; status?: string }) => {
    const qSearch = (overrides?.search ?? search).trim()
    const qEnv = overrides?.env ?? envFilter
    const qStatus = overrides?.status ?? statusFilter
    setLoading(true)
    setError(null)
    try {
      const [oRes, aRes] = await Promise.all([
        api.listOperations({
          search: qSearch,
          env: qEnv === '__all' ? '' : qEnv,
          status: qStatus === '__all' ? '' : qStatus,
          limit: '100',
        }),
        api.listAudit({ limit: '150' }),
      ])
      setOps(oRes.items ?? [])
      setAuditEntries(aRes.items ?? [])
    } catch (e) {
      setError(e instanceof Error ? e.message : t('audit.loadFailed'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void load()
  }, [envFilter, statusFilter])

  const hasOpFilters = search.trim() !== '' || envFilter !== '__all' || statusFilter !== '__all'

  const resetOpFilters = () => {
    setSearch('')
    if (envFilter === '__all' && statusFilter === '__all') {
      void load({ search: '' })
      return
    }
    setEnvFilter('__all')
    setStatusFilter('__all')
  }

  const chainActions = useMemo(
    () => Array.from(new Set(auditEntries.map((entry) => entry.action).filter(Boolean))).sort(),
    [auditEntries],
  )

  const filteredAuditEntries = useMemo(
    () =>
      chainActionFilter === '__all'
        ? auditEntries
        : auditEntries.filter((entry) => entry.action === chainActionFilter),
    [auditEntries, chainActionFilter],
  )

  const handleVerify = async () => {
    setVerifying(true)
    try {
      const res = await api.verifyAuditChain()
      setVerifyRes(res)
      if (res.valid) toast.success(t('audit.verifiedToast', { count: res.checked_count }))
      else toast.error(res.reason || t('audit.verifyFailedToast'))
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t('audit.verifyErrorToast'))
    } finally {
      setVerifying(false)
    }
  }

  const opColumns: ColumnDef<OperationRecord, unknown>[] = [
    {
      accessorKey: 'created_at_utc',
      header: t('audit.col.time'),
      meta: { className: 'w-[96px]' },
      cell: ({ row }) => (
        <span
          className="block truncate font-mono text-xs text-muted-foreground tabular"
          title={fmtDateTime(row.original.created_at_utc)}
        >
          {new Date(row.original.created_at_utc).toLocaleTimeString([], { hour12: false })}
        </span>
      ),
    },
    {
      accessorKey: 'target_ref',
      header: t('audit.col.target'),
      meta: { className: 'w-[180px]' },
      cell: ({ row }) => (
        <span className="block truncate font-mono text-xs font-semibold" title={row.original.target_ref}>
          {row.original.target_ref}
        </span>
      ),
    },
    {
      id: 'env',
      header: t('audit.col.env'),
      meta: { className: 'w-[104px]' },
      cell: ({ row }) => <MetaBadge items={catalog.environments} code={row.original.environment_code} />,
    },
    {
      id: 'risk',
      header: t('audit.col.risk'),
      meta: { className: 'w-[112px]' },
      cell: ({ row }) => <MetaBadge items={catalog.risk_levels} code={row.original.risk_level} />,
    },
    {
      id: 'status',
      header: t('audit.col.status'),
      meta: { className: 'w-[112px]' },
      cell: ({ row }) => <MetaBadge items={catalog.operation_statuses} code={row.original.status} />,
    },
    {
      accessorKey: 'query_redacted',
      header: t('audit.col.query'),
      meta: { className: 'w-auto' },
      cell: ({ row }) => (
        <span
          className="block truncate font-mono text-xs text-muted-foreground"
          title={row.original.query_redacted}
        >
          {row.original.query_redacted}
        </span>
      ),
    },
    {
      id: 'actions',
      header: '',
      meta: { className: 'w-[96px]' },
      cell: ({ row }) => (
        <div className="flex justify-end">
          <Button type="button" size="sm" variant="outline" onClick={() => setSelectedOp(row.original)}>
            {t('audit.inspect')}
          </Button>
        </div>
      ),
    },
  ]

  const auditColumns: ColumnDef<AuditEntry, unknown>[] = [
    {
      accessorKey: 'seq',
      header: '#',
      meta: { className: 'w-[68px]' },
      cell: ({ row }) => <span className="font-mono text-xs tabular">{row.original.seq}</span>,
    },
    {
      accessorKey: 'created_at_utc',
      header: t('audit.col.time'),
      meta: { className: 'w-[168px]' },
      cell: ({ row }) => <span className="block truncate font-mono text-xs text-muted-foreground tabular">{fmtDateTime(row.original.created_at_utc)}</span>,
    },
    {
      accessorKey: 'actor',
      header: t('audit.col.actor'),
      meta: { className: 'w-[160px]' },
      cell: ({ row }) => <span className="block truncate font-mono text-xs" title={row.original.actor}>{row.original.actor}</span>,
    },
    {
      accessorKey: 'action',
      header: t('audit.col.action'),
      meta: { className: 'w-[168px]' },
      cell: ({ row }) => (
        <Badge variant="outline" className="font-mono text-[11px]" title={row.original.action}>
          <span className="truncate">{row.original.action}</span>
        </Badge>
      ),
    },
    {
      accessorKey: 'target_id',
      header: t('audit.col.target'),
      meta: { className: 'w-auto' },
      cell: ({ row }) => <span className="block truncate font-mono text-xs" title={row.original.target_id}>{row.original.target_id}</span>,
    },
    {
      accessorKey: 'entry_hash',
      header: t('audit.col.hash'),
      meta: { className: 'w-[120px]' },
      cell: ({ row }) => <span className="block truncate font-mono text-xs text-muted-foreground tabular">{row.original.entry_hash.slice(0, 12)}</span>,
    },
  ]

  return (
    <div className="space-y-5">
      <PageHeader
        title={t('audit.title')}
        actions={
          <div className="flex items-center gap-2">
            <LoadingButton type="button" variant="outline" size="sm" pending={verifying} onClick={() => void handleVerify()}>
              <ShieldCheck className="size-3.5" />
              {t('audit.verifyChain')}
            </LoadingButton>
            <LoadingButton type="button" variant="outline" size="sm" pending={loading} onClick={() => void load()}>
              <RefreshCw className="size-3.5" />
              {t('common.refresh')}
            </LoadingButton>
          </div>
        }
      />

      {verifyRes && (
        <Notice tone={verifyRes.valid ? 'success' : 'error'}>
          {verifyRes.valid
            ? t('audit.chainIntact', {
                count: verifyRes.checked_count,
                head: verifyRes.last_hash?.slice(0, 16) ?? '',
              })
            : t('audit.chainBroken', {
                seq: verifyRes.first_broken_seq ?? 0,
                reason: verifyRes.reason ?? '',
              })}
        </Notice>
      )}
      {error && <Notice tone="error">{error}</Notice>}

      <Tabs value={view} onValueChange={(v) => setView(v as 'operations' | 'chain')}>
        <TabsList>
          <TabsTrigger value="operations">{t('audit.tab.operations', { count: ops.length })}</TabsTrigger>
          <TabsTrigger value="chain">{t('audit.tab.chain', { count: filteredAuditEntries.length })}</TabsTrigger>
        </TabsList>

        <TabsContent value="operations">
          <DataTable
            columns={opColumns}
            data={ops}
            fixedLayout
            tableClassName="min-w-[880px]"
            paginationLabels={paginationLabels}
            loading={loading}
            manualFiltering
            searchValue={search}
            onSearchChange={setSearch}
            onSearchSubmit={() => void load()}
            onSearchClear={() => void load({ search: '' })}
            searchPlaceholder={t('audit.searchPlaceholder')}
            searchClearLabel={t('common.clearSearch')}
            searchInputClassName="sm:w-72"
            emptyLabel={t('audit.emptyOps')}
            toolbarLeft={
              <>
                <FilterSelect
                  value={envFilter}
                  onValueChange={setEnvFilter}
                  options={[
                    { value: '__all', label: t('audit.allEnvs') },
                    ...catalog.environments.map((e) => ({
                      value: e.code,
                      label: resolveDisplayItem(catalog.environments, e.code, locale).label,
                    })),
                  ]}
                />
                <FilterSelect
                  value={statusFilter}
                  onValueChange={setStatusFilter}
                  options={[
                    { value: '__all', label: t('audit.allStatuses') },
                    ...catalog.operation_statuses.map((s) => ({
                      value: s.code,
                      label: resolveDisplayItem(catalog.operation_statuses, s.code, locale).label,
                    })),
                  ]}
                />
                <Button variant="outline" size="sm" onClick={() => void load()}>
                  {t('common.filter')}
                </Button>
                {hasOpFilters && (
                  <Button variant="ghost" size="sm" onClick={resetOpFilters}>
                    {t('common.reset')}
                  </Button>
                )}
              </>
            }
          />
        </TabsContent>
        <TabsContent value="chain">
          <DataTable
            columns={auditColumns}
            data={filteredAuditEntries}
            fixedLayout
            tableClassName="min-w-[860px]"
            paginationLabels={paginationLabels}
            loading={loading}
            searchPlaceholder={t('audit.chainSearchPlaceholder')}
            searchClearLabel={t('common.clearSearch')}
            searchInputClassName="sm:w-72"
            emptyLabel={t('audit.emptyAudit')}
            toolbarLeft={
              <>
                <FilterSelect
                  value={chainActionFilter}
                  onValueChange={setChainActionFilter}
                  options={[
                    { value: '__all', label: t('audit.allActions') },
                    ...chainActions.map((act) => ({ value: act, label: act })),
                  ]}
                />
                {chainActionFilter !== '__all' && (
                  <Button variant="ghost" size="sm" onClick={() => setChainActionFilter('__all')}>
                    {t('common.reset')}
                  </Button>
                )}
              </>
            }
          />
        </TabsContent>
      </Tabs>

      <DetailSheet
        open={Boolean(selectedOp)}
        onOpenChange={(o) => !o && setSelectedOp(null)}
        title={t('audit.sheetTitle', { id: selectedOp?.id ?? '' })}
        closeLabel={t('common.close')}
      >
        {selectedOp && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap gap-2">
              <MetaBadge items={catalog.environments} code={selectedOp.environment_code} />
              <MetaBadge items={catalog.engines} code={selectedOp.engine} />
              <MetaBadge items={catalog.risk_levels} code={selectedOp.risk_level} />
              <MetaBadge items={catalog.operation_statuses} code={selectedOp.status} />
            </div>
            <div className="grid grid-cols-2 gap-2 rounded-md border border-border p-3 [&>*]:min-w-0">
              <div>
                <span className="text-muted-foreground">{t('audit.detail.target')}</span>{' '}
                <span className="font-mono [overflow-wrap:anywhere]">{selectedOp.target_ref}</span>
              </div>
              <div>
                <span className="text-muted-foreground">{t('audit.detail.actor')}</span>{' '}
                <span className="font-mono [overflow-wrap:anywhere]">{selectedOp.actor}</span>
              </div>
              <div>
                <span className="text-muted-foreground">{t('audit.detail.rows')}</span>{' '}
                <span className="font-mono tabular">
                  {selectedOp.fetched_rows} / {selectedOp.returned_rows}
                </span>
              </div>
              <div>
                <span className="text-muted-foreground">{t('audit.detail.truncated')}</span>{' '}
                <span className="font-mono">
                  {String(selectedOp.truncated)} {selectedOp.cutoff_reason}
                </span>
              </div>
            </div>
            {selectedOp.reason && (
              <div>
                <div className="mb-1 text-muted-foreground">{t('audit.detail.reason')}</div>
                <div className="rounded-md border border-border p-2.5 text-sm">{selectedOp.reason}</div>
              </div>
            )}
            <div>
              <div className="mb-1 text-muted-foreground">{t('audit.detail.queryText')}</div>
              <pre className="max-h-60 overflow-auto rounded-md border border-border bg-muted/40 p-3 font-mono break-words [overflow-wrap:anywhere] whitespace-pre-wrap">
                {selectedOp.query_text}
              </pre>
            </div>
            {selectedOp.preflight?.plan_summary && (
              <div>
                <div className="mb-1 text-muted-foreground">{t('audit.detail.preflight')}</div>
                <pre className="overflow-auto rounded-md border border-border bg-muted/30 p-2.5 font-mono break-words [overflow-wrap:anywhere] whitespace-pre-wrap">
                  {selectedOp.preflight.plan_summary}
                </pre>
              </div>
            )}
            {selectedOp.error_message && (
              <Notice tone="error">
                [{selectedOp.error_code}] {selectedOp.error_message}
              </Notice>
            )}
          </div>
        )}
      </DetailSheet>
    </div>
  )
}
