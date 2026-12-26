import {
  Badge,
  Button,
  type ColumnDef,
  ConfirmAction,
  CopyButton,
  LoadingButton,
  Popover,
  PopoverContent,
  PopoverTrigger,
  StatusDot,
  toast,
} from '@x0c/ui'
import { ChevronDown, FolderGit2, GitBranch, Search, Wifi } from 'lucide-react'
import type { Dispatch, SetStateAction } from 'react'
import {
  api,
  type CredentialProfileRecord,
  type DisplayCatalog,
  type InstanceRecord,
  type NetworkProfileRecord,
  type PingResult,
  type SystemRecord,
  type TargetDetail,
} from '../../api'
import type { useI18n } from '../../lib/i18n'
import { MetaBadge } from '../MetaBadge'
import { DEFAULT_ENGINE_PORTS, type DialogKind, type SystemFormState } from './types'

export interface CatalogColumnsArgs {
  t: ReturnType<typeof useI18n>['t']
  catalog: DisplayCatalog
  pingByTargetRef: Record<string, PingResult>
  openErrorPopoverRef: string | null
  setOpenErrorPopoverRef: Dispatch<SetStateAction<string | null>>
  testingTargetId: string | null
  testingInstanceId: string | null
  setTestingInstanceId: Dispatch<SetStateAction<string | null>>
  setFormError: Dispatch<SetStateAction<string | null>>
  setDialog: Dispatch<SetStateAction<DialogKind | null>>
  setSysForm: Dispatch<SetStateAction<SystemFormState>>
  setInstForm: Dispatch<SetStateAction<Partial<InstanceRecord>>>
  setNetForm: Dispatch<SetStateAction<Partial<NetworkProfileRecord>>>
  setCredForm: Dispatch<SetStateAction<Partial<CredentialProfileRecord>>>
  setMultilineSecret: Dispatch<SetStateAction<boolean>>
  runTestTarget: (detail: TargetDetail) => Promise<void>
  openEditDatabase: (detail: TargetDetail) => void
  defaultCredForInstance: (instId: string) => string
  runDiscover: (inst: InstanceRecord, credId: string) => Promise<void>
  loadAll: () => Promise<void>
}

export function buildCatalogColumns(args: CatalogColumnsArgs) {
  const {
    t,
    catalog,
    pingByTargetRef,
    openErrorPopoverRef,
    setOpenErrorPopoverRef,
    testingTargetId,
    testingInstanceId,
    setTestingInstanceId,
    setFormError,
    setDialog,
    setSysForm,
    setInstForm,
    setNetForm,
    setCredForm,
    setMultilineSecret,
    runTestTarget,
    openEditDatabase,
    defaultCredForInstance,
    runDiscover,
    loadAll,
  } = args

  const targetColumns: ColumnDef<TargetDetail, unknown>[] = [
    {
      accessorKey: 'target.ref',
      header: t('catalog.col.target'),
      meta: { className: 'w-auto' },
      cell: ({ row }) => (
        <div
          data-target-ref={row.original.target.ref}
          className="flex w-full min-w-0 items-center gap-1.5"
          title={`${row.original.target.ref}${row.original.target.database_name ? ` (${row.original.target.database_name})` : ''}`}
        >
          <span className="min-w-0 truncate font-mono text-xs font-semibold">{row.original.target.ref}</span>
          {row.original.target.alias && (
            <Badge
              variant="outline"
              className="max-w-[112px] shrink-0 justify-start font-mono text-[11px]"
              title={row.original.target.alias}
            >
              <span className="truncate">{row.original.target.alias}</span>
            </Badge>
          )}
        </div>
      ),
    },
    {
      id: 'system',
      header: t('catalog.col.system'),
      meta: { className: 'w-[100px]' },
      cell: ({ row }) => (
        <span
          className="block truncate font-mono text-xs"
          title={row.original.owner_system?.slug ?? row.original.target.owner_system_id}
        >
          {row.original.owner_system?.slug ?? row.original.target.owner_system_id}
          {(row.original.linked_systems?.length ?? 0) > 0 && ` (+${row.original.linked_systems?.length})`}
        </span>
      ),
    },
    {
      id: 'env',
      header: t('catalog.col.env'),
      meta: { className: 'w-[104px]' },
      cell: ({ row }) => <MetaBadge items={catalog.environments} code={row.original.target.environment_code} />,
    },
    {
      id: 'engine',
      header: t('catalog.col.engine'),
      meta: { className: 'w-[122px]' },
      cell: ({ row }) =>
        row.original.instance ? <MetaBadge items={catalog.engines} code={row.original.instance.engine} /> : '—',
    },
    {
      id: 'health',
      header: t('catalog.col.status'),
      meta: { className: 'w-[136px]' },
      cell: ({ row }) => {
        const ref = row.original.target.ref
        const p = pingByTargetRef[ref]
        if (!p) {
          return <span className="block truncate font-mono text-xs text-muted-foreground">{row.original.target.status}</span>
        }
        if (p.reachable) {
          return (
            <StatusDot tone="success">
              <span className="font-mono text-xs tabular-nums" title={p.server_version || ''}>
                {p.latency_ms}ms
              </span>
            </StatusDot>
          )
        }
        const errText = p.error || t('catalog.unreachable')
        const isOpen = openErrorPopoverRef === ref
        return (
          <Popover
            open={isOpen}
            onOpenChange={(open) => setOpenErrorPopoverRef(open ? ref : null)}
          >
            <PopoverTrigger asChild>
              <button
                type="button"
                aria-label={t('catalog.pingDetailsAria', { ref })}
                title={errText}
                className="inline-flex max-w-full cursor-pointer items-center gap-1 rounded-md border border-destructive/25 bg-destructive/5 px-2 py-0.5 text-xs font-medium text-destructive transition-colors hover:bg-destructive/10 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-foreground"
              >
                <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-destructive" />
                <span className="min-w-0 truncate">{t('catalog.unreachable')}</span>
                <ChevronDown className="size-3 shrink-0 opacity-70" aria-hidden />
              </button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80 space-y-2.5 p-3.5 sm:w-96">
              <div className="flex items-center justify-between gap-2">
                <StatusDot tone="danger">{t('catalog.pingErrorTitle')}</StatusDot>
                <CopyButton
                  value={errText}
                  label={t('access.copy')}
                  copiedLabel={t('access.copied')}
                  copyFailedLabel={t('access.copyFailed')}
                  className="size-7"
                />
              </div>
              <pre className="max-h-40 overflow-y-auto rounded-md border border-border bg-muted/40 p-2.5 font-mono text-xs leading-relaxed break-words [overflow-wrap:anywhere] whitespace-pre-wrap text-foreground">
                {errText}
              </pre>
              <div className="flex items-center justify-end gap-2 pt-0.5">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setOpenErrorPopoverRef(null)
                    void runTestTarget(row.original)
                  }}
                >
                  <Wifi className="size-3.5" />
                  {t('catalog.retest')}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  onClick={() => openEditDatabase(row.original)}
                >
                  {t('catalog.editToFix')}
                </Button>
              </div>
            </PopoverContent>
          </Popover>
        )
      },
    },
    {
      id: 'actions',
      header: '',
      meta: { className: 'w-[224px]' },
      cell: ({ row }) => (
        <div className="flex shrink-0 items-center justify-end gap-1.5 whitespace-nowrap">
          <LoadingButton
            size="sm"
            variant="outline"
            pending={testingTargetId === row.original.target.id}
            onClick={() => void runTestTarget(row.original)}
          >
            <Wifi className="size-3.5" />
            {t('catalog.test')}
          </LoadingButton>
          <Button
            size="sm"
            variant="outline"
            onClick={() => openEditDatabase(row.original)}
          >
            {t('common.edit')}
          </Button>
          <ConfirmAction
            trigger={<Button size="sm" variant="ghost">{t('common.delete')}</Button>}
            title={t('catalog.deleteTargetTitle', { ref: row.original.target.ref })}
            description={t('catalog.deleteTargetDesc')}
            confirmLabel={t('common.delete')}
            cancelLabel={t('common.cancel')}
            destructive
            onConfirm={async () => {
              await api.deleteTarget(row.original.target.id)
              toast.success(t('catalog.targetDeleted'))
              await loadAll()
            }}
          />
        </div>
      ),
    },
  ]

  const systemColumns: ColumnDef<SystemRecord, unknown>[] = [
    {
      accessorKey: 'slug',
      header: t('catalog.col.slug'),
      meta: { className: 'w-[160px]' },
      cell: ({ row }) => <span className="block truncate font-mono text-xs font-semibold" title={row.original.slug}>{row.original.slug}</span>,
    },
    {
      accessorKey: 'name',
      header: t('catalog.col.name'),
      meta: { className: 'w-auto' },
      cell: ({ row }) => <span className="block truncate" title={row.original.name}>{row.original.name}</span>,
    },
    {
      accessorKey: 'owner',
      header: t('catalog.col.owner'),
      meta: { className: 'w-[136px]' },
      cell: ({ row }) => <span className="block truncate text-xs text-muted-foreground" title={row.original.owner || ''}>{row.original.owner || '—'}</span>,
    },
    {
      id: 'workspaces',
      header: t('catalog.col.workspaces'),
      meta: { className: 'w-[96px]' },
      cell: ({ row }) => (
        <span
          className="inline-flex items-center gap-1 font-mono text-xs text-muted-foreground tabular"
          title={(row.original.workspace_paths ?? []).join('\n')}
        >
          <FolderGit2 className="size-3.5 shrink-0" />
          {row.original.workspace_paths?.length ?? 0}
        </span>
      ),
    },
    {
      id: 'git_remotes',
      header: t('catalog.col.gitRemotes'),
      meta: { className: 'w-[96px]' },
      cell: ({ row }) => (
        <span
          className="inline-flex items-center gap-1 font-mono text-xs text-muted-foreground tabular"
          title={(row.original.git_remotes ?? []).join('\n')}
        >
          <GitBranch className="size-3.5 shrink-0" />
          {row.original.git_remotes?.length ?? 0}
        </span>
      ),
    },
    {
      id: 'actions',
      header: '',
      meta: { className: 'w-[152px]' },
      cell: ({ row }) => (
        <div className="flex shrink-0 items-center justify-end gap-1.5 whitespace-nowrap">
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              setFormError(null)
              setSysForm({
                id: row.original.id,
                slug: row.original.slug,
                name: row.original.name,
                owner: row.original.owner,
                description: row.original.description,
                tags: (row.original.tags ?? []).join(', '),
                workspace_paths: (row.original.workspace_paths ?? []).join('\n'),
                git_remotes: (row.original.git_remotes ?? []).join('\n'),
              })
              setDialog('systems')
            }}
          >
            {t('common.edit')}
          </Button>
          <ConfirmAction
            trigger={<Button size="sm" variant="ghost">{t('common.delete')}</Button>}
            title={t('catalog.deleteSystemTitle', { slug: row.original.slug })}
            description={t('catalog.deleteSystemDesc')}
            confirmLabel={t('common.delete')}
            cancelLabel={t('common.cancel')}
            destructive
            onConfirm={async () => {
              try {
                await api.deleteSystem(row.original.id)
                toast.success(t('catalog.systemDeleted'))
                await loadAll()
              } catch (e) {
                toast.error(e instanceof Error ? e.message : t('common.deleteFailed'))
              }
            }}
          />
        </div>
      ),
    },
  ]

  const instanceColumns: ColumnDef<InstanceRecord, unknown>[] = [
    {
      accessorKey: 'name',
      header: t('catalog.col.instance'),
      meta: { className: 'w-auto' },
      cell: ({ row }) => (
        <span className="block truncate font-mono text-xs font-semibold" title={row.original.name}>
          {row.original.name}
        </span>
      ),
    },
    {
      accessorKey: 'engine',
      header: t('catalog.col.engine'),
      meta: { className: 'w-[116px]' },
      cell: ({ row }) => <MetaBadge items={catalog.engines} code={row.original.engine} />,
    },
    {
      id: 'endpoint',
      header: t('catalog.col.endpoint'),
      meta: { className: 'w-[168px]' },
      cell: ({ row }) => {
        const isSQLite = row.original.engine === 'sqlite'
        const raw = isSQLite
          ? row.original.host
          : `${row.original.host}:${row.original.port || DEFAULT_ENGINE_PORTS[row.original.engine] || 'default'}`
        const display = isSQLite ? raw.replace(/^\/Users\/[^/]+/, '~') : raw
        return (
          <span className="block truncate font-mono text-xs text-muted-foreground" title={raw}>
            {display}
          </span>
        )
      },
    },
    {
      accessorKey: 'role',
      header: t('catalog.col.role'),
      meta: { className: 'w-[96px]' },
      cell: ({ row }) => <Badge variant="outline" className="font-mono text-[11px]">{row.original.role}</Badge>,
    },
    {
      id: 'actions',
      header: '',
      meta: { className: 'w-[336px]' },
      cell: ({ row }) => (
        <div className="flex shrink-0 items-center justify-end gap-1.5 whitespace-nowrap">
          <LoadingButton
            size="sm"
            variant="outline"
            pending={testingInstanceId === row.original.id}
            onClick={async () => {
              setTestingInstanceId(row.original.id)
              try {
                const credId = defaultCredForInstance(row.original.id)
                const res = await api.testInstance(row.original.id, credId ? { credential_id: credId } : {})
                if (res.reachable) {
                  toast.success(t('catalog.reachableToast', { ms: res.latency_ms, ver: res.server_version || '?' }))
                } else {
                  toast.error(res.error || t('catalog.unreachable'))
                }
              } catch (e) {
                toast.error(e instanceof Error ? e.message : t('catalog.pingFailed'))
              } finally {
                setTestingInstanceId(null)
              }
            }}
          >
            <Wifi className="size-3.5" />
            {t('catalog.test')}
          </LoadingButton>
          <Button
            size="sm"
            variant="outline"
            onClick={() => void runDiscover(row.original, defaultCredForInstance(row.original.id))}
          >
            <Search className="size-3.5" />
            {t('catalog.discover')}
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              setFormError(null)
              setInstForm({ ...row.original })
              setDialog('instances')
            }}
          >
            {t('common.edit')}
          </Button>
          <ConfirmAction
            trigger={<Button size="sm" variant="ghost">{t('common.delete')}</Button>}
            title={t('catalog.deleteInstanceTitle', { name: row.original.name })}
            confirmLabel={t('common.delete')}
            cancelLabel={t('common.cancel')}
            destructive
            onConfirm={async () => {
              try {
                await api.deleteInstance(row.original.id)
                toast.success(t('catalog.instanceDeleted'))
                await loadAll()
              } catch (e) {
                toast.error(e instanceof Error ? e.message : t('common.deleteFailed'))
              }
            }}
          />
        </div>
      ),
    },
  ]

  const netColumns: ColumnDef<NetworkProfileRecord, unknown>[] = [
    {
      accessorKey: 'name',
      header: t('catalog.col.name'),
      meta: { className: 'w-[170px]' },
      cell: ({ row }) => <span className="block truncate font-mono text-xs font-semibold" title={row.original.name}>{row.original.name}</span>,
    },
    {
      accessorKey: 'mode',
      header: t('catalog.col.mode'),
      meta: { className: 'w-[120px]' },
      cell: ({ row }) => <Badge variant="outline" className="font-mono text-[11px]">{row.original.mode}</Badge>,
    },
    {
      id: 'detail',
      header: t('catalog.col.endpoint'),
      meta: { className: 'w-auto' },
      cell: ({ row }) => {
        const text = row.original.bastion_host || row.original.proxy_url || t('catalog.direct')
        return <span className="block truncate font-mono text-xs text-muted-foreground" title={text}>{text}</span>
      },
    },
    {
      id: 'actions',
      header: '',
      meta: { className: 'w-[152px]' },
      cell: ({ row }) => (
        <div className="flex shrink-0 items-center justify-end gap-1.5 whitespace-nowrap">
          <Button size="sm" variant="outline" onClick={() => { setFormError(null); setNetForm({ ...row.original }); setDialog('networks') }}>{t('common.edit')}</Button>
          <ConfirmAction trigger={<Button size="sm" variant="ghost">{t('common.delete')}</Button>} title={t('catalog.deleteItemTitle', { name: row.original.name })} confirmLabel={t('common.delete')} cancelLabel={t('common.cancel')} destructive onConfirm={async () => { await api.deleteNetworkProfile(row.original.id); await loadAll() }} />
        </div>
      ),
    },
  ]

  const credColumns: ColumnDef<CredentialProfileRecord, unknown>[] = [
    {
      accessorKey: 'name',
      header: t('catalog.col.name'),
      meta: { className: 'w-auto' },
      cell: ({ row }) => <span className="block truncate font-mono text-xs font-semibold" title={row.original.name}>{row.original.name}</span>,
    },
    {
      accessorKey: 'kind',
      header: t('catalog.col.backend'),
      meta: { className: 'w-[116px]' },
      cell: ({ row }) => <Badge variant="outline" className="font-mono text-[11px]">{row.original.kind}</Badge>,
    },
    {
      accessorKey: 'access_level',
      header: t('catalog.col.access'),
      meta: { className: 'w-[116px]' },
      cell: ({ row }) => <Badge variant="outline" className="font-mono text-[11px]">{row.original.access_level}</Badge>,
    },
    {
      id: 'state',
      header: t('catalog.col.secret'),
      meta: { className: 'w-[96px]' },
      cell: ({ row }) => <span className="block truncate text-xs">{row.original.has_secret ? t('catalog.secretConfigured') : t('catalog.secretMissing')}</span>,
    },
    {
      id: 'actions',
      header: '',
      meta: { className: 'w-[152px]' },
      cell: ({ row }) => (
        <div className="flex shrink-0 items-center justify-end gap-1.5 whitespace-nowrap">
          <Button size="sm" variant="outline" onClick={() => { setFormError(null); setMultilineSecret(false); setCredForm({ ...row.original, secret_value: '' }); setDialog('credentials') }}>{t('common.edit')}</Button>
          <ConfirmAction trigger={<Button size="sm" variant="ghost">{t('common.delete')}</Button>} title={t('catalog.deleteItemTitle', { name: row.original.name })} confirmLabel={t('common.delete')} cancelLabel={t('common.cancel')} destructive onConfirm={async () => { await api.deleteCredential(row.original.id); await loadAll() }} />
        </div>
      ),
    },
  ]


  return {
    targetColumns,
    systemColumns,
    instanceColumns,
    netColumns,
    credColumns,
  }
}
