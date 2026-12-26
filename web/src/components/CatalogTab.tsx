import {
  Button,
  DataTable,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  FilterSelect,
  LoadingButton,
  Notice,
  PageHeader,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  toast,
} from '@x0c/ui'
import {
  ChevronDown,
  Download,
  KeyRound,
  Layers,
  Network,
  Plus,
  RefreshCw,
  Server,
  Wifi,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import {
  api,
  type BootstrapUser,
  type CredentialProfileRecord,
  type DisplayCatalog,
  type EnvironmentRecord,
  type InstanceRecord,
  type NetworkProfileRecord,
  type PingResult,
  type SystemRecord,
  type TargetDetail,
  type TargetRecord,
} from '../api'
import { useI18n, useTablePaginationLabels } from '../lib/i18n'
import { CatalogDatabaseDialog } from './catalog/CatalogDatabaseDialog'
import { CatalogResourceDialogs } from './catalog/CatalogResourceDialogs'
import { CatalogResourceSheets } from './catalog/CatalogResourceSheets'
import { buildCatalogColumns } from './catalog/catalogColumns'
import {
  ALL_SYSTEMS,
  DEFAULT_ENGINE_PORTS,
  EMPTY_DB_FORM,
  defaultAccessForEnvironment,
  filterCatalogTargets,
  isDatabaseConnectionModified,
  isDatabaseCredentialModified,
  resolveEditingPrimaryCredential,
  type CatalogSubTab,
  type DatabaseFormState,
  type DialogKind,
  type DiscoverSheetState,
  type PrimaryTab,
  type ResourceKind,
  type SystemFormState,
} from './catalog/types'

export type { CatalogSubTab }

export function CatalogTab({
  catalog,
  currentUser,
  onRefreshBootstrap,
  initialSubTab = 'targets',
  deepLinkCredential = null,
}: {
  catalog: DisplayCatalog
  currentUser?: BootstrapUser
  onRefreshBootstrap: () => Promise<void>
  initialSubTab?: CatalogSubTab
  deepLinkCredential?: string | null
}) {
  const { t } = useI18n()
  const paginationLabels = useTablePaginationLabels()
  const [subTab, setSubTab] = useState<PrimaryTab>(initialSubTab === 'systems' ? 'systems' : 'targets')
  const [resourceSheet, setResourceSheet] = useState<ResourceKind | null>(
    !deepLinkCredential && (initialSubTab === 'instances' || initialSubTab === 'networks' || initialSubTab === 'credentials')
      ? initialSubTab
      : null,
  )
  const handledDeepLinkRef = useRef<string | null>(null)
  const [systemFilter, setSystemFilter] = useState<string>(ALL_SYSTEMS)
  const [searchQuery, setSearchQuery] = useState<string>('')
  const [systems, setSystems] = useState<SystemRecord[]>([])
  const [envs, setEnvs] = useState<EnvironmentRecord[]>([])
  const [networks, setNetworks] = useState<NetworkProfileRecord[]>([])
  const [credentials, setCredentials] = useState<CredentialProfileRecord[]>([])
  const [instances, setInstances] = useState<InstanceRecord[]>([])
  const [targets, setTargets] = useState<TargetDetail[]>([])
  const [pingByTargetRef, setPingByTargetRef] = useState<Record<string, PingResult>>({})
  const [openErrorPopoverRef, setOpenErrorPopoverRef] = useState<string | null>(null)
  const [testingAll, setTestingAll] = useState(false)
  const [testingTargetId, setTestingTargetId] = useState<string | null>(null)
  const [testingInstanceId, setTestingInstanceId] = useState<string | null>(null)
  const [multilineSecret, setMultilineSecret] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const [dialog, setDialog] = useState<DialogKind | null>(null)
  const [saving, setSaving] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)

  const [editingTarget, setEditingTarget] = useState<TargetDetail | null>(null)
  const [dbMode, setDbMode] = useState<'fields' | 'uri'>('fields')
  const [showDbAdvanced, setShowDbAdvanced] = useState(false)
  const [dbForm, setDbForm] = useState<DatabaseFormState>(EMPTY_DB_FORM)
  const [pendingRevealRef, setPendingRevealRef] = useState<string | null>(null)

  const [sysForm, setSysForm] = useState<SystemFormState>({ id: '', slug: '', name: '', owner: '', description: '', tags: '', workspace_paths: '', git_remotes: '' })
  const [netForm, setNetForm] = useState<Partial<NetworkProfileRecord>>({
    id: '',
    name: '',
    mode: 'direct',
    proxy_url: '',
    bastion_host: '',
    bastion_port: 22,
    bastion_user: '',
    bastion_credential_id: '',
    ssh_strict_host_key: true,
    tls_mode: 'prefer',
  })
  const [credForm, setCredForm] = useState<Partial<CredentialProfileRecord>>({
    id: '',
    name: '',
    kind: 'keychain',
    access_level: 'read_only',
    username: '',
    env_var_name: '',
    exec_command: '',
    secret_value: '',
  })
  const [instForm, setInstForm] = useState<Partial<InstanceRecord>>({
    id: '',
    name: '',
    engine: 'postgres',
    host: '127.0.0.1',
    port: 5432,
    role: 'standalone',
    primary_instance_id: '',
    network_profile_id: '',
    tls_mode: 'prefer',
  })

  const [discoverSheet, setDiscoverSheet] = useState<DiscoverSheetState | null>(null)
  const [topologyText, setTopologyText] = useState('')

  const loadAll = async () => {
    setLoading(true)
    setError(null)
    try {
      const [sRes, eRes, nRes, cRes, iRes, tRes] = await Promise.all([
        api.listSystems(),
        api.listEnvironments(),
        api.listNetworkProfiles(),
        api.listCredentials(),
        api.listInstances(),
        api.listTargets(),
      ])
      setSystems(sRes.items ?? [])
      setEnvs(eRes.items ?? [])
      setNetworks(nRes.items ?? [])
      setCredentials(cRes.items ?? [])
      setInstances(iRes.items ?? [])
      setTargets(tRes.items ?? [])
    } catch (e) {
      setError(e instanceof Error ? e.message : t('catalog.loadFailed'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void loadAll()
  }, [])

  useEffect(() => {
    return api.subscribeEvents(['catalog_updated'], () => {
      void loadAll()
    })
  }, [])

  useEffect(() => {
    if (!deepLinkCredential || handledDeepLinkRef.current === deepLinkCredential) {
      return
    }
    const found = credentials.find(
      (c) => c.id === deepLinkCredential || c.name.toLowerCase() === deepLinkCredential.toLowerCase(),
    )
    if (!found) {
      return
    }
    handledDeepLinkRef.current = deepLinkCredential
    setCredForm({ ...found, secret_value: '' })
    setMultilineSecret(false)
    setFormError(null)
    setDialog('credentials')
  }, [deepLinkCredential, credentials])

  useEffect(() => {
    if (!pendingRevealRef) return
    const exists = targets.some((item) => item.target.ref === pendingRevealRef)
    if (!exists) return
    const targetRef = pendingRevealRef
    setPendingRevealRef(null)
    requestAnimationFrame(() => {
      const el = document.querySelector(`[data-target-ref="${CSS.escape(targetRef)}"]`)
      if (el instanceof HTMLElement) {
        const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
        el.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'nearest' })
      }
    })
  }, [pendingRevealRef, targets])

  const credById = useMemo(() => {
    const map = new Map<string, CredentialProfileRecord>()
    for (const c of credentials) map.set(c.id, c)
    return map
  }, [credentials])

  const filteredTargets = useMemo(
    () => filterCatalogTargets(targets, systemFilter, searchQuery),
    [targets, systemFilter, searchQuery],
  )

  const defaultAccessForEnv = (envCode: string): 'read_only' | 'read_write' =>
    defaultAccessForEnvironment(envs, envCode)

  const editingPrimaryCred = useMemo<CredentialProfileRecord | null>(
    () => resolveEditingPrimaryCredential(editingTarget, credById),
    [editingTarget, credById],
  )

  const editingInstanceUsageCount = useMemo(() => {
    const instId = editingTarget?.instance?.id
    if (!instId) return 0
    return targets.filter((item) => item.target.instance_id === instId).length
  }, [editingTarget, targets])

  const editingCredUsageCount = useMemo(() => {
    if (!editingPrimaryCred) return 0
    const cid = editingPrimaryCred.id
    return targets.filter(
      (item) => item.target.ro_credential_id === cid || item.target.rw_credential_id === cid,
    ).length
  }, [editingPrimaryCred, targets])

  const isEditingConnectionModified = useMemo(
    () => isDatabaseConnectionModified(editingTarget, dbForm),
    [editingTarget, dbForm],
  )

  const isEditingCredModified = useMemo(
    () => isDatabaseCredentialModified(editingTarget, dbForm, editingPrimaryCred),
    [editingTarget, editingPrimaryCred, dbForm],
  )

  const defaultTargetForInstance = (instId: string): TargetRecord | undefined =>
    targets.find((item) => item.target.instance_id === instId && (item.target.ro_credential_id || item.target.rw_credential_id))?.target

  const defaultCredForInstance = (instId: string): string => {
    const found = defaultTargetForInstance(instId)
    return found?.ro_credential_id || found?.rw_credential_id || ''
  }

  const runTestTarget = async (detail: TargetDetail) => {
    setTestingTargetId(detail.target.id)
    try {
      const res = await api.testTarget(detail.target.id)
      setPingByTargetRef((prev) => ({ ...prev, [detail.target.ref]: res }))
      if (res.reachable) {
        setOpenErrorPopoverRef((cur) => (cur === detail.target.ref ? null : cur))
        toast.success(t('catalog.reachableToast', { ms: res.latency_ms, ver: res.server_version || '?' }))
      } else {
        toast.error(res.error || t('catalog.unreachable'))
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t('catalog.pingFailed'))
    } finally {
      setTestingTargetId(null)
    }
  }

  const runTestAll = async () => {
    setTestingAll(true)
    try {
      const res = await api.testAllTargets()
      const next: Record<string, PingResult> = {}
      let okCount = 0
      for (const r of res.results ?? []) {
        next[r.target_ref] = r
        if (r.reachable) okCount++
      }
      setPingByTargetRef((prev) => ({ ...prev, ...next }))
      const total = (res.results ?? []).length
      if (okCount === total) toast.success(t('catalog.allReachable', { total }))
      else toast.info(t('catalog.partialReachable', { ok: okCount, total }))
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t('catalog.batchTestFailed'))
    } finally {
      setTestingAll(false)
    }
  }

  const runDiscover = async (inst: InstanceRecord, credId: string) => {
    const defTgt = targets.find((item) => item.target.instance_id === inst.id && (item.target.ro_credential_id === credId || item.target.rw_credential_id === credId))
    const dbName = defTgt?.target.database_name || ''
    setDiscoverSheet({ instance: inst, credentialId: credId, databases: [], loading: true, error: null })
    try {
      const res = await api.discoverInstance(inst.id, {
        ...(credId ? { credential_id: credId } : {}),
        ...(dbName ? { database_name: dbName } : {}),
      })
      setDiscoverSheet({
        instance: inst,
        credentialId: credId,
        databases: res.databases ?? [],
        loading: false,
        error: null,
      })
    } catch (e) {
      setDiscoverSheet({
        instance: inst,
        credentialId: credId,
        databases: [],
        loading: false,
        error: e instanceof Error ? e.message : t('catalog.discoveryFailed'),
      })
    }
  }

  const defaultResourceScope = (): { scope_type: 'global' | 'system'; scope_id: string } => {
    if (currentUser && !currentUser.is_platform_admin && systems.length > 0) {
      const sysId = systemFilter !== ALL_SYSTEMS ? systemFilter : systems[0].id
      return { scope_type: 'system', scope_id: sysId }
    }
    return { scope_type: 'global', scope_id: 'global' }
  }

  const openResourceCreate = (kind: ResourceKind) => {
    setFormError(null)
    const defScope = defaultResourceScope()
    if (kind === 'networks') {
      setNetForm({ id: '', name: '', ...defScope, mode: 'direct', proxy_url: '', bastion_host: '', bastion_port: 22, bastion_user: '', bastion_credential_id: '', ssh_strict_host_key: true, tls_mode: 'prefer' })
    } else if (kind === 'credentials') {
      setMultilineSecret(false)
      setCredForm({ id: '', name: '', ...defScope, kind: 'keychain', access_level: 'read_only', username: '', env_var_name: '', exec_command: '', secret_value: '' })
    } else {
      setInstForm({ id: '', name: '', ...defScope, engine: 'postgres', host: '127.0.0.1', port: 5432, role: 'standalone', primary_instance_id: '', network_profile_id: '', tls_mode: 'prefer' })
    }
    setDialog(kind)
  }

  const openCreate = () => {
    setFormError(null)
    if (subTab === 'systems') {
      setSysForm({ id: '', slug: '', name: '', owner: '', description: '', tags: '', workspace_paths: '', git_remotes: '' })
      setDialog('systems')
      return
    }
    const defSys = systemFilter !== ALL_SYSTEMS ? systemFilter : (systems[0]?.id ?? '__new__')
    const defEnv = envs[0]?.code ?? 'dev'
    setEditingTarget(null)
    setDbMode('fields')
    setShowDbAdvanced(false)
    setDbForm({
      ...EMPTY_DB_FORM,
      systemChoice: defSys,
      env: defEnv,
      access_level: defaultAccessForEnv(defEnv),
    })
    setDialog('database')
  }

  const openEditDatabase = (detail: TargetDetail) => {
    setFormError(null)
    setOpenErrorPopoverRef(null)
    const inst = detail.instance
    const engine = inst?.engine ?? 'postgres'
    const roId = detail.target.ro_credential_id ?? ''
    const rwId = detail.target.rw_credential_id ?? ''
    const hasDualCreds = Boolean(roId && rwId && roId !== rwId)
    const singleId = rwId || roId
    const primaryCred = singleId
      ? (credById.get(singleId) ?? detail.rw_credential ?? detail.ro_credential ?? null)
      : null

    setEditingTarget(detail)
    setDbMode('fields')
    setShowDbAdvanced(false)
    setDbForm({
      dsn: '',
      engine,
      host: inst?.host ?? '',
      port: engine === 'sqlite' ? 0 : (inst?.port ?? DEFAULT_ENGINE_PORTS[engine] ?? 5432),
      database: detail.target.database_name ?? '',
      systemChoice: detail.target.owner_system_id || (systems[0]?.id ?? '__new__'),
      newSystemSlug: '',
      linkedSystemIds: detail.target.linked_system_ids ?? [],
      env: detail.target.environment_code || (envs[0]?.code ?? 'dev'),
      alias: detail.target.alias ?? '',
      ref: detail.target.ref ?? '',
      description: detail.target.description ?? '',
      status: detail.target.status ?? 'active',
      instanceChoice: inst?.id ?? '__auto__',
      network: inst?.network_profile_id ?? '',
      tlsMode: inst?.tls_mode ?? '',
      credMode: hasDualCreds ? 'existing' : 'inline',
      user: primaryCred?.username ?? '',
      secret_value: '',
      access_level: primaryCred?.access_level ?? defaultAccessForEnv(detail.target.environment_code),
      roCredId: roId,
      rwCredId: rwId,
      testOnSave: false,
    })
    setDialog('database')
  }

  const openAttachDiscovered = (inst: InstanceRecord, dbName: string, credId: string) => {
    const defSys = systemFilter !== ALL_SYSTEMS ? systemFilter : (systems[0]?.id ?? '__new__')
    const sysSlug = systems.find((s) => s.id === defSys)?.slug ?? 'system'
    const defEnv = envs[0]?.code ?? 'dev'
    const pickedCred = credId ? credById.get(credId) : undefined
    const isRW = pickedCred?.access_level === 'read_write'
    setFormError(null)
    setEditingTarget(null)
    setDbMode('fields')
    setShowDbAdvanced(true)
    setDbForm({
      ...EMPTY_DB_FORM,
      engine: inst.engine,
      host: inst.host,
      port: inst.engine === 'sqlite' ? 0 : (inst.port || DEFAULT_ENGINE_PORTS[inst.engine] || 5432),
      database: dbName,
      systemChoice: defSys,
      env: defEnv,
      ref: `${sysSlug}/${defEnv}/${dbName.replace(/[^A-Za-z0-9_-]/g, '_')}`,
      instanceChoice: inst.id,
      network: inst.network_profile_id ?? '',
      tlsMode: inst.tls_mode ?? '',
      credMode: credId ? 'existing' : 'inline',
      roCredId: credId && !isRW ? credId : '',
      rwCredId: credId && isRW ? credId : '',
      access_level: pickedCred?.access_level ?? defaultAccessForEnv(defEnv),
    })
    setDiscoverSheet(null)
    setDialog('database')
  }

  const handleSave = async () => {
    setSaving(true)
    setFormError(null)
    try {
      if (dialog === 'database') {
        const systemSlug = dbForm.systemChoice === '__new__' ? dbForm.newSystemSlug.trim() : dbForm.systemChoice
        const isSQLite = dbForm.engine === 'sqlite'

        if (editingTarget) {
          const pickedDifferentInstance =
            dbForm.instanceChoice !== '__auto__' &&
            dbForm.instanceChoice !== (editingTarget.instance?.id ?? '') &&
            !isEditingConnectionModified
          const res = await api.updateDatabase(editingTarget.target.id, {
            ref: dbForm.ref.trim() || undefined,
            alias: dbForm.alias.trim(),
            description: dbForm.description.trim(),
            status: dbForm.status,
            system: systemSlug || undefined,
            linked_system_ids: dbForm.linkedSystemIds,
            env: dbForm.env,
            database: isSQLite ? dbForm.host.trim() : dbForm.database.trim(),
            instance_id: pickedDifferentInstance ? dbForm.instanceChoice : undefined,
            engine: dbForm.engine,
            host: dbForm.host.trim(),
            port: isSQLite ? 0 : dbForm.port,
            network: isSQLite ? '' : dbForm.network,
            tls_mode: isSQLite ? '' : dbForm.tlsMode,
            connection_edited: isEditingConnectionModified,
            credential_mode: isSQLite ? 'inline' : dbForm.credMode,
            user: dbForm.user.trim(),
            access_level: dbForm.access_level,
            secret_value: dbForm.secret_value,
            secret_provided: dbForm.secret_value !== '',
            ro_cred: dbForm.roCredId,
            rw_cred: dbForm.rwCredId,
            test: dbForm.testOnSave,
          })
          setDialog(null)
          setEditingTarget(null)
          if (res.ping) {
            setPingByTargetRef((prev) => ({ ...prev, [res.target.ref]: res.ping! }))
            if (res.ping.reachable) {
              toast.success(t('catalog.reachableToast', { ms: res.ping.latency_ms, ver: res.ping.server_version || '?' }))
            } else {
              toast.error(res.ping.error || t('catalog.unreachable'))
            }
          } else {
            toast.success(t('common.saved'))
          }
          await loadAll()
          return
        }

        const isCreateSQLite = dbMode === 'fields' && dbForm.engine === 'sqlite'
        const res = await api.addDatabase({
          ...(dbMode === 'uri'
            ? { dsn: dbForm.dsn.trim() }
            : {
                engine: dbForm.engine,
                host: dbForm.host.trim(),
                port: isCreateSQLite ? 0 : dbForm.port,
                database: isCreateSQLite ? dbForm.host.trim() : dbForm.database.trim(),
                tls_mode: isCreateSQLite ? undefined : dbForm.tlsMode || undefined,
                ...(isCreateSQLite || dbForm.credMode === 'existing'
                  ? {}
                  : {
                      user: dbForm.user.trim(),
                      secret_value: dbForm.secret_value,
                      secret_provided: dbForm.secret_value !== '',
                    }),
              }),
          system: systemSlug || undefined,
          linked_system_ids: dbForm.linkedSystemIds.length > 0 ? dbForm.linkedSystemIds : undefined,
          env: dbForm.env,
          alias: dbForm.alias.trim() || undefined,
          ref: dbForm.ref.trim() || undefined,
          description: dbForm.description.trim() || undefined,
          status: dbForm.status,
          network: isCreateSQLite ? undefined : dbForm.network || undefined,
          instance: dbForm.instanceChoice !== '__auto__' ? dbForm.instanceChoice : undefined,
          ...(dbForm.credMode === 'existing'
            ? {
                ro_cred: dbForm.roCredId || undefined,
                rw_cred: dbForm.rwCredId || undefined,
              }
            : { access_level: dbForm.access_level }),
          test: dbForm.testOnSave,
        })
        setDialog(null)
        setPendingRevealRef(res.target.ref)
        if (res.ping) {
          setPingByTargetRef((prev) => ({ ...prev, [res.target.ref]: res.ping! }))
          if (res.ping.reachable) {
            toast.success(t('catalog.reachableToast', { ms: res.ping.latency_ms, ver: res.ping.server_version || '?' }))
          } else {
            toast.error(res.ping.error || t('catalog.unreachable'))
          }
        } else {
          toast.success(t('common.saved'))
        }
        await loadAll()
        return
      }
      if (dialog === 'systems') {
        await api.saveSystem({
          id: sysForm.id || undefined,
          slug: sysForm.slug.trim(),
          name: sysForm.name.trim(),
          owner: sysForm.owner.trim(),
          description: sysForm.description.trim(),
          tags: sysForm.tags.split(',').map((s) => s.trim()).filter(Boolean),
          workspace_paths: sysForm.workspace_paths.split('\n').map((s) => s.trim()).filter(Boolean),
          git_remotes: sysForm.git_remotes.split('\n').map((s) => s.trim()).filter(Boolean),
        })
      } else if (dialog === 'networks') {
        await api.saveNetworkProfile(netForm)
      } else if (dialog === 'credentials') {
        await api.saveCredential(credForm)
      } else if (dialog === 'instances') {
        await api.saveInstance(instForm)
      } else if (dialog === 'topology') {
        await api.importTopology(topologyText)
        await onRefreshBootstrap()
      }
      setDialog(null)
      toast.success(t('common.saved'))
      await loadAll()
    } catch (e) {
      setFormError(e instanceof Error ? e.message : t('common.saveFailed'))
    } finally {
      setSaving(false)
    }
  }


  const { targetColumns, systemColumns, instanceColumns, netColumns, credColumns } = buildCatalogColumns({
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
  })

  const isExternalPrimaryCred = Boolean(
    editingTarget &&
      dbForm.credMode === 'inline' &&
      editingPrimaryCred &&
      editingPrimaryCred.kind !== 'keychain',
  )

  const passwordPlaceholder = editingTarget
    ? editingPrimaryCred?.has_secret
      ? t('catalog.addDb.passwordKeep')
      : t('catalog.addDb.passwordMissing')
    : t('catalog.addDb.passwordPh')

  return (
    <div className="space-y-5">
      <PageHeader
        title={t('catalog.title')}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="sm">
                  <Layers className="size-3.5" />
                  {t('catalog.resources')}
                  <ChevronDown className="size-3.5 opacity-60" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem onClick={() => setResourceSheet('instances')}>
                  <Server className="size-3.5" />
                  {t('catalog.resources.instances', { count: instances.length })}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setResourceSheet('networks')}>
                  <Network className="size-3.5" />
                  {t('catalog.resources.networks', { count: networks.length })}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setResourceSheet('credentials')}>
                  <KeyRound className="size-3.5" />
                  {t('catalog.resources.credentials', { count: credentials.length })}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
            <Button
              variant="outline"
              size="sm"
              onClick={async () => {
                try {
                  const yamlText = await api.exportTopologyYAML()
                  setTopologyText(yamlText)
                  setFormError(null)
                  setDialog('topology')
                } catch (e) {
                  toast.error(e instanceof Error ? e.message : t('catalog.exportFailed'))
                }
              }}
            >
              <Download className="size-3.5" />
              {t('catalog.topologyYaml')}
            </Button>
            <LoadingButton type="button" variant="outline" size="sm" pending={loading} onClick={() => void loadAll()}>
              <RefreshCw className="size-3.5" />
              {t('common.refresh')}
            </LoadingButton>
            <Button size="sm" onClick={openCreate}>
              <Plus />
              {t('common.new')}
            </Button>
          </div>
        }
      />

      {error && <Notice tone="error">{error}</Notice>}

      <Tabs value={subTab} onValueChange={(v) => setSubTab(v as PrimaryTab)}>
        <TabsList>
          <TabsTrigger value="targets">{t('catalog.tabs.targets', { count: filteredTargets.length })}</TabsTrigger>
          <TabsTrigger value="systems">{t('catalog.tabs.systems', { count: systems.length })}</TabsTrigger>
        </TabsList>

        <TabsContent value="targets">
          <DataTable
            columns={targetColumns}
            data={filteredTargets}
            fixedLayout
            tableClassName="min-w-[920px]"
            paginationLabels={paginationLabels}
            loading={loading}
            manualFiltering
            searchValue={searchQuery}
            onSearchChange={setSearchQuery}
            searchPlaceholder={t('catalog.searchPlaceholder')}
            searchClearLabel={t('common.clearSearch')}
            searchInputClassName="sm:w-72"
            emptyLabel={t('catalog.empty.targets')}
            toolbarLeft={
              <>
                <FilterSelect
                  value={systemFilter}
                  onValueChange={setSystemFilter}
                  placeholder={t('catalog.filterSystem')}
                  options={[
                    { value: ALL_SYSTEMS, label: t('catalog.allSystems', { count: systems.length }) },
                    ...systems.map((s) => ({ value: s.id, label: `${s.name} (${s.slug})` })),
                  ]}
                />
                {(searchQuery.trim() !== '' || systemFilter !== ALL_SYSTEMS) && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setSearchQuery('')
                      setSystemFilter(ALL_SYSTEMS)
                    }}
                  >
                    {t('common.reset')}
                  </Button>
                )}
              </>
            }
            toolbarRight={
              <LoadingButton
                variant="outline"
                size="sm"
                pending={testingAll}
                disabled={targets.length === 0}
                onClick={() => void runTestAll()}
              >
                <Wifi className="size-3.5" />
                {t('catalog.testAll')}
              </LoadingButton>
            }
          />
        </TabsContent>
        <TabsContent value="systems">
          <DataTable
            columns={systemColumns}
            data={systems}
            fixedLayout
            tableClassName="min-w-[780px]"
            paginationLabels={paginationLabels}
            loading={loading}
            searchPlaceholder={t('common.search')}
            searchClearLabel={t('common.clearSearch')}
            emptyLabel={t('catalog.empty.systems')}
          />
        </TabsContent>
      </Tabs>

      <CatalogDatabaseDialog
        dialog={dialog}
        setDialog={setDialog}
        editingTarget={editingTarget}
        setEditingTarget={setEditingTarget}
        dbMode={dbMode}
        setDbMode={setDbMode}
        showDbAdvanced={showDbAdvanced}
        setShowDbAdvanced={setShowDbAdvanced}
        dbForm={dbForm}
        setDbForm={setDbForm}
        catalog={catalog}
        systems={systems}
        envs={envs}
        instances={instances}
        networks={networks}
        credentials={credentials}
        editingPrimaryCred={editingPrimaryCred}
        editingInstanceUsageCount={editingInstanceUsageCount}
        editingCredUsageCount={editingCredUsageCount}
        isEditingConnectionModified={isEditingConnectionModified}
        isEditingCredModified={isEditingCredModified}
        isExternalPrimaryCred={isExternalPrimaryCred}
        passwordPlaceholder={passwordPlaceholder}
        defaultAccessForEnv={defaultAccessForEnv}
        saving={saving}
        formError={formError}
        handleSave={handleSave}
      />

      <CatalogResourceDialogs
        dialog={dialog}
        setDialog={setDialog}
        catalog={catalog}
        systems={systems}
        systemFilter={systemFilter}
        instances={instances}
        networks={networks}
        credentials={credentials}
        sysForm={sysForm}
        setSysForm={setSysForm}
        instForm={instForm}
        setInstForm={setInstForm}
        netForm={netForm}
        setNetForm={setNetForm}
        credForm={credForm}
        setCredForm={setCredForm}
        multilineSecret={multilineSecret}
        setMultilineSecret={setMultilineSecret}
        topologyText={topologyText}
        setTopologyText={setTopologyText}
        saving={saving}
        formError={formError}
        handleSave={handleSave}
      />

      <CatalogResourceSheets
        resourceSheet={resourceSheet}
        setResourceSheet={setResourceSheet}
        discoverSheet={discoverSheet}
        setDiscoverSheet={setDiscoverSheet}
        instances={instances}
        networks={networks}
        credentials={credentials}
        instanceColumns={instanceColumns}
        netColumns={netColumns}
        credColumns={credColumns}
        openResourceCreate={openResourceCreate}
        runDiscover={runDiscover}
        openAttachDiscovered={openAttachDiscovered}
      />
    </div>
  )
}
