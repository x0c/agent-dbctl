import {
  Button,
  FormDialog,
  FormField,
  Input,
  Notice,
  PasswordInput,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Switch,
} from '@x0c/ui'
import { ChevronDown, ChevronRight } from 'lucide-react'
import type { Dispatch, SetStateAction } from 'react'
import type {
  CredentialProfileRecord,
  DisplayCatalog,
  EnvironmentRecord,
  InstanceRecord,
  NetworkProfileRecord,
  SystemRecord,
  TargetDetail,
  TargetRecord,
} from '../../api'
import { resolveDisplayItem } from '../../lib/catalog'
import { useI18n } from '../../lib/i18n'
import { DEFAULT_ENGINE_PORTS, type DatabaseFormState, type DialogKind } from './types'

export interface CatalogDatabaseDialogProps {
  dialog: DialogKind | null
  setDialog: Dispatch<SetStateAction<DialogKind | null>>
  editingTarget: TargetDetail | null
  setEditingTarget: Dispatch<SetStateAction<TargetDetail | null>>
  dbMode: 'fields' | 'uri'
  setDbMode: Dispatch<SetStateAction<'fields' | 'uri'>>
  showDbAdvanced: boolean
  setShowDbAdvanced: Dispatch<SetStateAction<boolean>>
  dbForm: DatabaseFormState
  setDbForm: Dispatch<SetStateAction<DatabaseFormState>>
  catalog: DisplayCatalog
  systems: SystemRecord[]
  envs: EnvironmentRecord[]
  instances: InstanceRecord[]
  networks: NetworkProfileRecord[]
  credentials: CredentialProfileRecord[]
  editingPrimaryCred: CredentialProfileRecord | null
  editingInstanceUsageCount: number
  editingCredUsageCount: number
  isEditingConnectionModified: boolean
  isEditingCredModified: boolean
  isExternalPrimaryCred: boolean
  passwordPlaceholder: string
  defaultAccessForEnv: (envCode: string) => 'read_only' | 'read_write'
  saving: boolean
  formError: string | null
  handleSave: () => Promise<void>
}

export function CatalogDatabaseDialog(props: CatalogDatabaseDialogProps) {
  const { locale, t } = useI18n()
  const {
    dialog,
    setDialog,
    editingTarget,
    setEditingTarget,
    dbMode,
    setDbMode,
    showDbAdvanced,
    setShowDbAdvanced,
    dbForm,
    setDbForm,
    catalog,
    systems,
    envs,
    instances,
    networks,
    credentials,
    editingPrimaryCred,
    editingInstanceUsageCount,
    editingCredUsageCount,
    isEditingConnectionModified,
    isEditingCredModified,
    isExternalPrimaryCred,
    passwordPlaceholder,
    defaultAccessForEnv,
    saving,
    formError,
    handleSave,
  } = props

  return (
      <FormDialog
        open={dialog === 'database'}
        onOpenChange={(o) => {
          if (!o) {
            setDialog(null)
            setEditingTarget(null)
          }
        }}
        title={editingTarget ? t('catalog.dialog.editDb') : t('catalog.dialog.addDb')}
        submitLabel={t('common.save')}
        cancelLabel={t('common.cancel')}
        error={formError}
        pending={saving}
        onSubmit={handleSave}
      >
        {!editingTarget && (
          <div className="grid grid-cols-2 gap-1 rounded-md border border-border bg-muted/40 p-1">
            <Button
              type="button"
              size="sm"
              variant={dbMode === 'fields' ? 'default' : 'ghost'}
              className="h-7 text-xs"
              onClick={() => setDbMode('fields')}
            >
              {t('catalog.addDb.modeFields')}
            </Button>
            <Button
              type="button"
              size="sm"
              variant={dbMode === 'uri' ? 'default' : 'ghost'}
              className="h-7 text-xs"
              onClick={() => setDbMode('uri')}
            >
              {t('catalog.addDb.modeUri')}
            </Button>
          </div>
        )}

        {!editingTarget && dbMode === 'uri' ? (
          <div className="grid gap-3 sm:grid-cols-[1fr_160px]">
            <FormField label={t('catalog.addDb.dsn')} htmlFor="db-dsn">
              <Input
                id="db-dsn"
                value={dbForm.dsn}
                onChange={(e) => setDbForm((p) => ({ ...p, dsn: e.target.value }))}
                placeholder={t('catalog.addDb.dsnPh')}
                className="font-mono text-xs"
              />
            </FormField>
            <FormField label={t('catalog.field.environment')} htmlFor="db-env-uri">
              <Select value={dbForm.env} onValueChange={(v) => setDbForm((p) => ({ ...p, env: v }))}>
                <SelectTrigger id="db-env-uri"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {envs.map((e) => (
                    <SelectItem key={e.code} value={e.code}>
                      {resolveDisplayItem(catalog.environments, e.code, locale).label} ({e.safety_tier})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </FormField>
          </div>
        ) : (
          <>
            <div className="grid grid-cols-2 gap-3">
              <FormField label={t('catalog.field.engine')} htmlFor="db-engine">
                <Select
                  value={dbForm.engine}
                  onValueChange={(v) =>
                    setDbForm((p) => {
                      const prevDef = DEFAULT_ENGINE_PORTS[p.engine] ?? 0
                      const nextDef = DEFAULT_ENGINE_PORTS[v] ?? 0
                      const keepCustomPort = p.port && p.port !== prevDef && v !== 'sqlite'
                      return {
                        ...p,
                        instanceChoice: '__auto__',
                        engine: v,
                        port: v === 'sqlite' ? 0 : keepCustomPort ? p.port : nextDef,
                        host: v === 'sqlite' && p.host === '127.0.0.1' ? '' : p.host,
                      }
                    })
                  }
                >
                  <SelectTrigger id="db-engine"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {dbForm.engine && !catalog.engines.some((e) => e.code === dbForm.engine) && (
                      <SelectItem value={dbForm.engine}>{dbForm.engine}</SelectItem>
                    )}
                    {catalog.engines.map((e) => (
                      <SelectItem key={e.code} value={e.code}>
                        {resolveDisplayItem(catalog.engines, e.code, locale).label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </FormField>
              <FormField label={t('catalog.field.environment')} htmlFor="db-env">
                <Select
                  value={dbForm.env}
                  onValueChange={(v) =>
                    setDbForm((p) => ({
                      ...p,
                      env: v,
                      ...(editingTarget ? {} : { access_level: defaultAccessForEnv(v) }),
                    }))
                  }
                >
                  <SelectTrigger id="db-env"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {envs.map((e) => (
                      <SelectItem key={e.code} value={e.code}>
                        {resolveDisplayItem(catalog.environments, e.code, locale).label} ({e.safety_tier})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </FormField>
            </div>

            {dbForm.engine === 'sqlite' ? (
              <FormField label={t('catalog.field.sqlitePath')} htmlFor="db-sqlite-path">
                <Input
                  id="db-sqlite-path"
                  value={dbForm.host}
                  onChange={(e) => setDbForm((p) => ({ ...p, instanceChoice: '__auto__', host: e.target.value, port: 0 }))}
                  placeholder="~/.config/app/data.db"
                />
              </FormField>
            ) : (
              <>
                <div className="grid grid-cols-[1fr_110px] gap-3">
                  <FormField label={t('catalog.field.host')} htmlFor="db-host">
                    <Input id="db-host" value={dbForm.host} onChange={(e) => setDbForm((p) => ({ ...p, instanceChoice: '__auto__', host: e.target.value }))} />
                  </FormField>
                  <FormField label={t('catalog.field.port')} htmlFor="db-port">
                    <Input
                      id="db-port"
                      type="number"
                      value={dbForm.port}
                      onChange={(e) => setDbForm((p) => ({ ...p, instanceChoice: '__auto__', port: Number(e.target.value) }))}
                    />
                  </FormField>
                </div>
                <FormField label={t('catalog.field.databaseName')} htmlFor="db-database">
                  <Input
                    id="db-database"
                    value={dbForm.database}
                    onChange={(e) => setDbForm((p) => ({ ...p, database: e.target.value }))}
                    placeholder="orders"
                  />
                </FormField>

                {dbForm.credMode === 'existing' ? (
                  <div className="grid grid-cols-2 gap-3">
                    <FormField label={t('catalog.field.roCredential')} htmlFor="db-ro-cred">
                      <Select
                        value={dbForm.roCredId || '__none'}
                        onValueChange={(v) => setDbForm((p) => ({ ...p, roCredId: v === '__none' ? '' : v }))}
                      >
                        <SelectTrigger id="db-ro-cred"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="__none">{t('common.none')}</SelectItem>
                          {credentials.map((c) => (
                            <SelectItem key={c.id} value={c.id}>{c.name} ({c.access_level})</SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </FormField>
                    <FormField label={t('catalog.field.rwCredential')} htmlFor="db-rw-cred">
                      <Select
                        value={dbForm.rwCredId || '__none'}
                        onValueChange={(v) => setDbForm((p) => ({ ...p, rwCredId: v === '__none' ? '' : v }))}
                      >
                        <SelectTrigger id="db-rw-cred"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="__none">{t('common.none')}</SelectItem>
                          {credentials.map((c) => (
                            <SelectItem key={c.id} value={c.id}>{c.name} ({c.access_level})</SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </FormField>
                  </div>
                ) : (
                  <>
                    <div className="grid grid-cols-2 gap-3">
                      <FormField label={t('catalog.field.username')} htmlFor="db-username">
                        <Input
                          id="db-username"
                          value={dbForm.user}
                          onChange={(e) => setDbForm((p) => ({ ...p, user: e.target.value }))}
                        />
                      </FormField>
                      <FormField label={t('catalog.addDb.password')} htmlFor="db-password">
                        <PasswordInput
                          id="db-password"
                          value={dbForm.secret_value}
                          disabled={isExternalPrimaryCred}
                          onChange={(e) => setDbForm((p) => ({ ...p, secret_value: e.target.value }))}
                          placeholder={passwordPlaceholder}
                          showLabel={t('catalog.addDb.passwordShow')}
                          hideLabel={t('catalog.addDb.passwordHide')}
                        />
                      </FormField>
                    </div>
                    {isExternalPrimaryCred && editingPrimaryCred && (
                      <Notice tone="info">
                        {t('catalog.addDb.externalCredHint', {
                          kind: editingPrimaryCred.kind,
                          source: editingPrimaryCred.env_var_name || editingPrimaryCred.exec_command || editingPrimaryCred.name,
                        })}
                      </Notice>
                    )}
                  </>
                )}
              </>
            )}
          </>
        )}

        <div className={dbForm.systemChoice === '__new__' ? 'grid grid-cols-2 gap-3' : undefined}>
          <FormField label={t('catalog.field.ownerSystem')} htmlFor="db-owner-system">
            <Select
              value={dbForm.systemChoice}
              onValueChange={(v) =>
                setDbForm((p) => ({
                  ...p,
                  systemChoice: v,
                  linkedSystemIds: p.linkedSystemIds.filter((id) => id !== v),
                }))
              }
            >
              <SelectTrigger id="db-owner-system"><SelectValue /></SelectTrigger>
              <SelectContent>
                {systems.map((s) => (
                  <SelectItem key={s.id} value={s.id}>{s.name} ({s.slug})</SelectItem>
                ))}
                <SelectItem value="__new__">{t('catalog.addDb.newSystem')}</SelectItem>
              </SelectContent>
            </Select>
          </FormField>
          {dbForm.systemChoice === '__new__' && (
            <FormField label={t('catalog.addDb.systemSlug')} htmlFor="db-new-system-slug">
              <Input
                id="db-new-system-slug"
                value={dbForm.newSystemSlug}
                onChange={(e) => setDbForm((p) => ({ ...p, newSystemSlug: e.target.value }))}
                placeholder="order-core"
              />
            </FormField>
          )}
        </div>

        {editingTarget && editingInstanceUsageCount > 1 && isEditingConnectionModified && (
          <Notice tone="info">
            {t('catalog.addDb.sharedInstanceNotice', { count: editingInstanceUsageCount })}
          </Notice>
        )}
        {editingTarget && editingCredUsageCount > 1 && isEditingCredModified && (
          <Notice tone="info">
            {t('catalog.addDb.sharedCredNotice', { count: editingCredUsageCount })}
          </Notice>
        )}

        <button
          type="button"
          className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground"
          onClick={() => setShowDbAdvanced((v) => !v)}
        >
          {showDbAdvanced ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
          {t('catalog.addDb.advanced')}
        </button>

        {showDbAdvanced && (
          <div className="space-y-3 rounded-md border border-border p-3">
            <div className="grid grid-cols-2 gap-3">
              <FormField label={t('catalog.field.alias')} htmlFor="db-alias">
                <Input
                  id="db-alias"
                  value={dbForm.alias}
                  onChange={(e) => setDbForm((p) => ({ ...p, alias: e.target.value }))}
                  placeholder="prod-orders"
                />
              </FormField>
              <FormField label={t('catalog.field.ref')} htmlFor="db-ref">
                <Input
                  id="db-ref"
                  value={dbForm.ref}
                  onChange={(e) => setDbForm((p) => ({ ...p, ref: e.target.value }))}
                  placeholder={t('catalog.addDb.refPh')}
                />
              </FormField>
            </div>

            {dbForm.engine !== 'sqlite' && (
              <div className="grid grid-cols-2 gap-3">
                <FormField label={t('catalog.field.networkProfile')} htmlFor="db-network">
                  <Select
                    value={dbForm.network || '__direct'}
                    onValueChange={(v) => setDbForm((p) => ({ ...p, instanceChoice: '__auto__', network: v === '__direct' ? '' : v }))}
                  >
                    <SelectTrigger id="db-network"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="__direct">{t('catalog.field.directDefault')}</SelectItem>
                      {networks.map((n) => (
                        <SelectItem key={n.id} value={n.id}>{n.name} ({n.mode})</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </FormField>
                <FormField label={t('catalog.field.tlsMode')} htmlFor="db-tls-mode">
                  <Select
                    value={dbForm.tlsMode || '__default'}
                    onValueChange={(v) => setDbForm((p) => ({ ...p, instanceChoice: '__auto__', tlsMode: v === '__default' ? '' : v }))}
                  >
                    <SelectTrigger id="db-tls-mode"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="__default">{t('catalog.addDb.tlsDefault')}</SelectItem>
                      <SelectItem value="prefer">prefer</SelectItem>
                      <SelectItem value="disable">disable</SelectItem>
                      <SelectItem value="require">require</SelectItem>
                      <SelectItem value="verify-ca">verify-ca</SelectItem>
                      <SelectItem value="verify-full">verify-full</SelectItem>
                    </SelectContent>
                  </Select>
                </FormField>
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              {dbForm.engine !== 'sqlite' && dbForm.credMode === 'inline' && (
                <FormField label={t('catalog.field.accessLevel')} htmlFor="db-access-level">
                  <Select
                    value={dbForm.access_level}
                    onValueChange={(v) => setDbForm((p) => ({ ...p, access_level: v as 'read_only' | 'read_write' }))}
                  >
                    <SelectTrigger id="db-access-level"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="read_only">read_only</SelectItem>
                      <SelectItem value="read_write">read_write</SelectItem>
                    </SelectContent>
                  </Select>
                </FormField>
              )}
              <FormField label={t('catalog.field.status')} htmlFor="db-status">
                <Select
                  value={dbForm.status}
                  onValueChange={(v) => setDbForm((p) => ({ ...p, status: v as TargetRecord['status'] }))}
                >
                  <SelectTrigger id="db-status"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="active">{t('catalog.status.active')}</SelectItem>
                    <SelectItem value="maintenance">{t('catalog.status.maintenance')}</SelectItem>
                    <SelectItem value="disabled">{t('catalog.status.disabled')}</SelectItem>
                  </SelectContent>
                </Select>
              </FormField>
            </div>

            {dbForm.engine !== 'sqlite' && credentials.length > 0 && (
              <FormField label={t('catalog.addDb.credBindingMode')} htmlFor="db-cred-mode">
                <Select
                  value={dbForm.credMode}
                  onValueChange={(v) => setDbForm((p) => ({ ...p, credMode: v as 'inline' | 'existing' }))}
                >
                  <SelectTrigger id="db-cred-mode"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="inline">{t('catalog.addDb.credSourceAuto')}</SelectItem>
                    <SelectItem value="existing">{t('catalog.addDb.credSourceExisting')}</SelectItem>
                  </SelectContent>
                </Select>
              </FormField>
            )}

            {instances.length > 0 && dbMode === 'fields' && (
              <FormField label={t('catalog.addDb.instanceReuse')} htmlFor="db-instance">
                <Select
                  value={dbForm.instanceChoice}
                  onValueChange={(v) => {
                    if (v === '__auto__') {
                      setDbForm((p) => ({ ...p, instanceChoice: '__auto__' }))
                      return
                    }
                    const picked = instances.find((item) => item.id === v)
                    if (!picked) return
                    setDbForm((p) => ({
                      ...p,
                      instanceChoice: picked.id,
                      engine: picked.engine,
                      host: picked.host,
                      port: picked.engine === 'sqlite' ? 0 : picked.port,
                      network: picked.network_profile_id ?? '',
                      tlsMode: picked.tls_mode ?? '',
                    }))
                  }}
                >
                  <SelectTrigger id="db-instance"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__auto__">{t('catalog.addDb.instanceAuto')}</SelectItem>
                    {instances.map((i) => (
                      <SelectItem key={i.id} value={i.id}>
                        {i.name} ({i.engine})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </FormField>
            )}

            {systems.some((s) => s.id !== dbForm.systemChoice) && (
              <FormField label={t('catalog.field.linkedSystems')}>
                <div className="flex flex-wrap gap-1.5">
                  {systems
                    .filter((s) => s.id !== dbForm.systemChoice)
                    .map((s) => {
                      const active = dbForm.linkedSystemIds.includes(s.id)
                      return (
                        <Button
                          key={s.id}
                          type="button"
                          size="sm"
                          variant={active ? 'default' : 'outline'}
                          className="h-7 px-2 font-mono text-xs"
                          onClick={() =>
                            setDbForm((p) => {
                              const next = p.linkedSystemIds.includes(s.id)
                                ? p.linkedSystemIds.filter((id) => id !== s.id)
                                : [...p.linkedSystemIds, s.id]
                              return { ...p, linkedSystemIds: next }
                            })
                          }
                        >
                          {s.slug}
                        </Button>
                      )
                    })}
                </div>
              </FormField>
            )}

            <FormField label={t('catalog.field.description')} htmlFor="db-description">
              <Input
                id="db-description"
                value={dbForm.description}
                onChange={(e) => setDbForm((p) => ({ ...p, description: e.target.value }))}
              />
            </FormField>

            <label className="flex items-center justify-between text-sm">
              <span>{t('catalog.addDb.testOnSave')}</span>
              <Switch
                checked={dbForm.testOnSave}
                onCheckedChange={(c) => setDbForm((p) => ({ ...p, testOnSave: c }))}
              />
            </label>
          </div>
        )}
      </FormDialog>
  )
}
