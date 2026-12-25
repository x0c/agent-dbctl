import {
  Badge,
  type ColumnDef,
  DataTable,
  LoadingButton,
  Notice,
  PageHeader,
  Panel,
  StatusDot,
  toast,
} from '@x0c/ui'
import { RefreshCw } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api, type DiscoveredPlugin, type DriverMetadata } from '../api'
import { useI18n, useTablePaginationLabels } from '../lib/i18n'

export function DriversTab() {
  const { t } = useI18n()
  const paginationLabels = useTablePaginationLabels()
  const [drivers, setDrivers] = useState<DriverMetadata[]>([])
  const [plugins, setPlugins] = useState<DiscoveredPlugin[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await api.listDrivers()
      setDrivers(res.drivers ?? [])
      setPlugins(res.plugins ?? [])
    } catch (e) {
      setError(e instanceof Error ? e.message : t('drivers.loadFailed'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void load()
  }, [])

  const reloadPlugins = async () => {
    setLoading(true)
    try {
      await api.reloadPlugins()
      await load()
      toast.success(t('drivers.reloadedToast'))
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t('drivers.reloadFailed'))
      setLoading(false)
    }
  }

  const driverCols: ColumnDef<DriverMetadata, unknown>[] = [
    {
      accessorKey: 'engine',
      header: t('drivers.col.engine'),
      meta: { className: 'w-[128px]' },
      cell: ({ row }) => <span className="block truncate font-mono text-xs font-semibold" title={row.original.engine}>{row.original.engine}</span>,
    },
    {
      accessorKey: 'display_name',
      header: t('drivers.col.name'),
      meta: { className: 'w-[170px]' },
      cell: ({ row }) => <span className="block truncate" title={row.original.display_name}>{row.original.display_name}</span>,
    },
    {
      accessorKey: 'family',
      header: t('drivers.col.family'),
      meta: { className: 'w-[100px]' },
      cell: ({ row }) => (
        <Badge variant="outline" className="font-mono text-[11px]">
          <span className="truncate">{row.original.family}</span>
        </Badge>
      ),
    },
    {
      accessorKey: 'tier',
      header: t('drivers.col.tier'),
      meta: { className: 'w-[96px]' },
      cell: ({ row }) => (
        <Badge variant="outline" className="font-mono text-[11px]">
          <span className="truncate">{row.original.tier}</span>
        </Badge>
      ),
    },
    {
      id: 'capabilities',
      header: t('drivers.col.capabilities'),
      meta: { className: 'w-auto' },
      cell: ({ row }) => {
        const text = (row.original.capabilities ?? []).join(', ')
        return (
          <span className="block truncate font-mono text-xs text-muted-foreground" title={text}>
            {text}
          </span>
        )
      },
    },
    {
      id: 'status',
      header: t('drivers.col.status'),
      meta: { className: 'w-[108px]' },
      cell: ({ row }) => (
        <StatusDot tone={row.original.verified ? 'success' : 'danger'}>
          {row.original.verified ? t('drivers.verified') : t('drivers.invalid')}
        </StatusDot>
      ),
    },
  ]

  const pluginCols: ColumnDef<DiscoveredPlugin, unknown>[] = [
    {
      id: 'id',
      header: t('drivers.col.pluginId'),
      meta: { className: 'w-[180px]' },
      cell: ({ row }) => <span className="block truncate font-mono text-xs font-semibold" title={row.original.Manifest.id || ''}>{row.original.Manifest.id || '—'}</span>,
    },
    {
      id: 'engine',
      header: t('drivers.col.engine'),
      meta: { className: 'w-[130px]' },
      cell: ({ row }) => <span className="block truncate font-mono text-xs">{row.original.Manifest.engine || '—'}</span>,
    },
    {
      id: 'version',
      header: t('drivers.col.version'),
      meta: { className: 'w-[110px]' },
      cell: ({ row }) => <span className="block truncate font-mono text-xs tabular">{row.original.Manifest.version || '—'}</span>,
    },
    {
      id: 'verified',
      header: t('drivers.col.check'),
      meta: { className: 'w-auto' },
      cell: ({ row }) => {
        const text = row.original.Verified
          ? t('drivers.verifiedApi', { ver: row.original.Manifest.host_api_version })
          : row.original.VerificationErr
        return (
          <StatusDot tone={row.original.Verified ? 'success' : 'danger'}>
            <span className="font-mono text-xs" title={text}>
              {text}
            </span>
          </StatusDot>
        )
      },
    },
  ]

  return (
    <div className="space-y-5">
      <PageHeader
        title={t('drivers.title')}
        actions={
          <LoadingButton type="button" variant="outline" size="sm" pending={loading} onClick={() => void reloadPlugins()}>
            <RefreshCw className="size-3.5" />
            {t('drivers.reloadPlugins')}
          </LoadingButton>
        }
      />

      {error && <Notice tone="error">{error}</Notice>}

      <Panel title={t('drivers.activeTitle')} flush>
        <DataTable
          columns={driverCols}
          data={drivers}
          fixedLayout
          tableClassName="min-w-[780px]"
          paginationLabels={paginationLabels}
          searchPlaceholder={t('common.search')}
          searchClearLabel={t('common.clearSearch')}
          emptyLabel={t('drivers.emptyDrivers')}
          className="rounded-none border-0"
        />
      </Panel>

      <Panel title={t('drivers.pluginsTitle')} flush>
        <DataTable
          columns={pluginCols}
          data={plugins}
          fixedLayout
          tableClassName="min-w-[640px]"
          paginationLabels={paginationLabels}
          searchPlaceholder={t('common.search')}
          searchClearLabel={t('common.clearSearch')}
          emptyLabel={t('drivers.emptyPlugins')}
          className="rounded-none border-0"
        />
      </Panel>
    </div>
  )
}
