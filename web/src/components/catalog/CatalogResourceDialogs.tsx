import {
  Button,
  FormDialog,
  FormField,
  Input,
  PasswordInput,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Switch,
  Textarea,
} from '@x0c/ui'
import { Upload } from 'lucide-react'
import type { Dispatch, SetStateAction } from 'react'
import type {
  CredentialProfileRecord,
  DisplayCatalog,
  InstanceRecord,
  NetworkProfileRecord,
  SystemRecord,
} from '../../api'
import { resolveDisplayItem } from '../../lib/catalog'
import { useI18n } from '../../lib/i18n'
import { ALL_SYSTEMS, DEFAULT_ENGINE_PORTS, type DialogKind, type SystemFormState } from './types'

export interface CatalogResourceDialogsProps {
  dialog: DialogKind | null
  setDialog: Dispatch<SetStateAction<DialogKind | null>>
  catalog: DisplayCatalog
  systems: SystemRecord[]
  systemFilter: string
  instances: InstanceRecord[]
  networks: NetworkProfileRecord[]
  credentials: CredentialProfileRecord[]
  sysForm: SystemFormState
  setSysForm: Dispatch<SetStateAction<SystemFormState>>
  instForm: Partial<InstanceRecord>
  setInstForm: Dispatch<SetStateAction<Partial<InstanceRecord>>>
  netForm: Partial<NetworkProfileRecord>
  setNetForm: Dispatch<SetStateAction<Partial<NetworkProfileRecord>>>
  credForm: Partial<CredentialProfileRecord>
  setCredForm: Dispatch<SetStateAction<Partial<CredentialProfileRecord>>>
  multilineSecret: boolean
  setMultilineSecret: Dispatch<SetStateAction<boolean>>
  topologyText: string
  setTopologyText: Dispatch<SetStateAction<string>>
  saving: boolean
  formError: string | null
  handleSave: () => Promise<void>
}

export function CatalogResourceDialogs(props: CatalogResourceDialogsProps) {
  const { locale, t } = useI18n()
  const {
    dialog,
    setDialog,
    catalog,
    systems,
    systemFilter,
    instances,
    networks,
    credentials,
    sysForm,
    setSysForm,
    instForm,
    setInstForm,
    netForm,
    setNetForm,
    credForm,
    setCredForm,
    multilineSecret,
    setMultilineSecret,
    topologyText,
    setTopologyText,
    saving,
    formError,
    handleSave,
  } = props

  const renderScopeFields = (
    scopeType: 'global' | 'system' | undefined,
    scopeId: string | undefined,
    onChange: (next: { scope_type: 'global' | 'system'; scope_id: string }) => void,
  ) => {
    const curType = scopeType === 'system' ? 'system' : 'global'
    return (
      <div className="grid grid-cols-2 gap-3">
        <FormField label={t('policies.field.scopeType')}>
          <Select
            value={curType}
            onValueChange={(v) => {
              const st = v === 'system' ? 'system' : 'global'
              onChange({
                scope_type: st,
                scope_id: st === 'global' ? 'global' : (systemFilter !== ALL_SYSTEMS ? systemFilter : systems[0]?.id ?? ''),
              })
            }}
          >
            <SelectTrigger><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="global">global</SelectItem>
              <SelectItem value="system" disabled={systems.length === 0}>system</SelectItem>
            </SelectContent>
          </Select>
        </FormField>
        <FormField label={t('policies.field.scopeTarget')}>
          {curType === 'global' ? (
            <Input value="global" disabled />
          ) : (
            <Select
              value={scopeId || '__pick__'}
              onValueChange={(v) => onChange({ scope_type: 'system', scope_id: v === '__pick__' ? '' : v })}
            >
              <SelectTrigger><SelectValue placeholder={t('policies.field.selectScope')} /></SelectTrigger>
              <SelectContent>
                <SelectItem value="__pick__" disabled>{t('policies.field.selectScope')}</SelectItem>
                {systems.map((s) => (
                  <SelectItem key={s.id} value={s.id}>{s.slug}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
        </FormField>
      </div>
    )
  }

  return (
    <>
      <FormDialog
        open={dialog === 'systems'}
        onOpenChange={(o) => !o && setDialog(null)}
        title={sysForm.id ? t('catalog.dialog.editSystem') : t('catalog.dialog.newSystem')}
        submitLabel={t('common.save')}
        cancelLabel={t('common.cancel')}
        error={formError}
        pending={saving}
        onSubmit={handleSave}
      >
        <FormField label={t('catalog.field.slug')}>
          <Input value={sysForm.slug} onChange={(e) => setSysForm((p) => ({ ...p, slug: e.target.value }))} placeholder="order-core" />
        </FormField>
        <FormField label={t('catalog.field.name')}>
          <Input value={sysForm.name} onChange={(e) => setSysForm((p) => ({ ...p, name: e.target.value }))} placeholder="Order Core" />
        </FormField>
        <FormField label={t('catalog.field.owner')}>
          <Input value={sysForm.owner} onChange={(e) => setSysForm((p) => ({ ...p, owner: e.target.value }))} placeholder="commerce-platform" />
        </FormField>
        <FormField label={t('catalog.field.description')}>
          <Input value={sysForm.description} onChange={(e) => setSysForm((p) => ({ ...p, description: e.target.value }))} />
        </FormField>
        <FormField label={t('catalog.field.tags')}>
          <Input value={sysForm.tags} onChange={(e) => setSysForm((p) => ({ ...p, tags: e.target.value }))} placeholder="core, payments" />
        </FormField>
        <FormField label={t('catalog.field.workspaces')}>
          <Textarea rows={3} value={sysForm.workspace_paths} onChange={(e) => setSysForm((p) => ({ ...p, workspace_paths: e.target.value }))} placeholder="~/Codes/order-core" />
        </FormField>
        <FormField label={t('catalog.field.gitRemotes')}>
          <Textarea rows={2} value={sysForm.git_remotes} onChange={(e) => setSysForm((p) => ({ ...p, git_remotes: e.target.value }))} placeholder="github.com/org/order-core" />
        </FormField>
      </FormDialog>

      <FormDialog
        open={dialog === 'instances'}
        onOpenChange={(o) => !o && setDialog(null)}
        title={instForm.id ? t('catalog.dialog.editInstance') : t('catalog.dialog.newInstance')}
        submitLabel={t('common.save')}
        cancelLabel={t('common.cancel')}
        error={formError}
        pending={saving}
        onSubmit={handleSave}
      >
        <FormField label={t('catalog.field.name')}>
          <Input value={instForm.name ?? ''} onChange={(e) => setInstForm((p) => ({ ...p, name: e.target.value }))} placeholder="rds-order-prod-01" />
        </FormField>
        {renderScopeFields(instForm.scope_type, instForm.scope_id, (sc) => setInstForm((p) => ({ ...p, ...sc })))}
        <div className="grid grid-cols-2 gap-3">
          <FormField label={t('catalog.field.engine')}>
            <Select
              value={instForm.engine ?? 'postgres'}
              onValueChange={(v) =>
                setInstForm((p) => {
                  const prevDef = DEFAULT_ENGINE_PORTS[p.engine ?? 'postgres'] ?? 0
                  const nextDef = DEFAULT_ENGINE_PORTS[v] ?? 0
                  const keepCustomPort = p.port && p.port !== prevDef && v !== 'sqlite'
                  return {
                    ...p,
                    engine: v,
                    port: v === 'sqlite' ? 0 : keepCustomPort ? p.port : nextDef,
                    host: v === 'sqlite' && p.host === '127.0.0.1' ? '' : p.host,
                  }
                })
              }
            >
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                {instForm.engine && !catalog.engines.some((e) => e.code === instForm.engine) && (
                  <SelectItem value={instForm.engine}>{instForm.engine}</SelectItem>
                )}
                {catalog.engines.map((e) => (
                  <SelectItem key={e.code} value={e.code}>
                    {resolveDisplayItem(catalog.engines, e.code, locale).label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </FormField>
          <FormField label={t('catalog.field.role')}>
            <Select
              value={instForm.role ?? 'standalone'}
              onValueChange={(v) =>
                setInstForm((p) => ({
                  ...p,
                  role: v as InstanceRecord['role'],
                  primary_instance_id: v === 'replica' ? (p.primary_instance_id ?? '') : '',
                }))
              }
            >
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="standalone">standalone</SelectItem>
                <SelectItem value="primary">primary</SelectItem>
                <SelectItem value="replica">replica</SelectItem>
              </SelectContent>
            </Select>
          </FormField>
        </div>
        {instForm.role === 'replica' && (
          <FormField label={t('catalog.field.primaryInstance')}>
            <Select
              value={instForm.primary_instance_id || '__none'}
              onValueChange={(v) => setInstForm((p) => ({ ...p, primary_instance_id: v === '__none' ? '' : v }))}
            >
              <SelectTrigger><SelectValue placeholder={t('catalog.field.selectPrimary')} /></SelectTrigger>
              <SelectContent>
                <SelectItem value="__none">{t('common.none')}</SelectItem>
                {instances
                  .filter((candidate) => candidate.id !== instForm.id && candidate.role === 'primary')
                  .map((candidate) => (
                    <SelectItem key={candidate.id} value={candidate.id}>
                      {candidate.name} ({candidate.engine})
                    </SelectItem>
                  ))}
              </SelectContent>
            </Select>
          </FormField>
        )}
        {instForm.engine === 'sqlite' ? (
          <FormField label={t('catalog.field.sqlitePath')}>
            <Input
              value={instForm.host ?? ''}
              onChange={(e) => setInstForm((p) => ({ ...p, host: e.target.value, port: 0 }))}
              placeholder="~/.config/app/data.db"
            />
          </FormField>
        ) : (
          <>
            <div className="grid grid-cols-[1fr_110px] gap-3">
              <FormField label={t('catalog.field.host')}>
                <Input value={instForm.host ?? ''} onChange={(e) => setInstForm((p) => ({ ...p, host: e.target.value }))} />
              </FormField>
              <FormField label={t('catalog.field.port')}>
                <Input type="number" value={instForm.port ?? 0} onChange={(e) => setInstForm((p) => ({ ...p, port: Number(e.target.value) }))} />
              </FormField>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <FormField label={t('catalog.field.networkProfile')}>
                <Select value={instForm.network_profile_id || '__direct'} onValueChange={(v) => setInstForm((p) => ({ ...p, network_profile_id: v === '__direct' ? '' : v }))}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__direct">{t('catalog.field.directDefault')}</SelectItem>
                    {networks.map((n) => (
                      <SelectItem key={n.id} value={n.id}>{n.name} ({n.mode})</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </FormField>
              <FormField label={t('catalog.field.tlsMode')}>
                <Select value={instForm.tls_mode || 'prefer'} onValueChange={(v) => setInstForm((p) => ({ ...p, tls_mode: v }))}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="prefer">prefer</SelectItem>
                    <SelectItem value="disable">disable</SelectItem>
                    <SelectItem value="require">require</SelectItem>
                    <SelectItem value="verify-ca">verify-ca</SelectItem>
                    <SelectItem value="verify-full">verify-full</SelectItem>
                  </SelectContent>
                </Select>
              </FormField>
            </div>
          </>
        )}
      </FormDialog>

      <FormDialog
        open={dialog === 'networks'}
        onOpenChange={(o) => !o && setDialog(null)}
        title={netForm.id ? t('catalog.dialog.editNetwork') : t('catalog.dialog.newNetwork')}
        submitLabel={t('common.save')}
        cancelLabel={t('common.cancel')}
        error={formError}
        pending={saving}
        onSubmit={handleSave}
      >
        <FormField label={t('catalog.field.name')}>
          <Input value={netForm.name ?? ''} onChange={(e) => setNetForm((p) => ({ ...p, name: e.target.value }))} />
        </FormField>
        {renderScopeFields(netForm.scope_type, netForm.scope_id, (sc) => setNetForm((p) => ({ ...p, ...sc })))}
        <FormField label={t('catalog.field.mode')}>
          <Select value={netForm.mode ?? 'direct'} onValueChange={(v) => setNetForm((p) => ({ ...p, mode: v as NetworkProfileRecord['mode'] }))}>
            <SelectTrigger><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="direct">direct</SelectItem>
              <SelectItem value="ssh_tunnel">ssh_tunnel</SelectItem>
              <SelectItem value="socks5">socks5</SelectItem>
              <SelectItem value="http_proxy">http_proxy</SelectItem>
            </SelectContent>
          </Select>
        </FormField>
        {netForm.mode === 'ssh_tunnel' && (
          <>
            <div className="grid grid-cols-[1fr_100px] gap-3">
              <FormField label={t('catalog.field.bastionHost')}><Input value={netForm.bastion_host ?? ''} onChange={(e) => setNetForm((p) => ({ ...p, bastion_host: e.target.value }))} /></FormField>
              <FormField label={t('catalog.field.port')}><Input type="number" value={netForm.bastion_port ?? 22} onChange={(e) => setNetForm((p) => ({ ...p, bastion_port: Number(e.target.value) }))} /></FormField>
            </div>
            <FormField label={t('catalog.field.bastionUser')}><Input value={netForm.bastion_user ?? ''} onChange={(e) => setNetForm((p) => ({ ...p, bastion_user: e.target.value }))} /></FormField>
            <FormField label={t('catalog.field.bastionCred')}>
              <Select value={netForm.bastion_credential_id || '__none'} onValueChange={(v) => setNetForm((p) => ({ ...p, bastion_credential_id: v === '__none' ? '' : v }))}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none">{t('catalog.field.noneSshAgent')}</SelectItem>
                  {credentials.map((c) => <SelectItem key={c.id} value={c.id}>{c.name}</SelectItem>)}
                </SelectContent>
              </Select>
            </FormField>
            <div className="flex items-center justify-between">
              <span className="text-sm">{t('catalog.field.strictHostKey')}</span>
              <Switch checked={Boolean(netForm.ssh_strict_host_key)} onCheckedChange={(c) => setNetForm((p) => ({ ...p, ssh_strict_host_key: c }))} />
            </div>
          </>
        )}
        {(netForm.mode === 'socks5' || netForm.mode === 'http_proxy') && (
          <FormField label={t('catalog.field.proxyUrl')}><Input value={netForm.proxy_url ?? ''} onChange={(e) => setNetForm((p) => ({ ...p, proxy_url: e.target.value }))} placeholder="socks5://127.0.0.1:1080" /></FormField>
        )}
      </FormDialog>

      <FormDialog
        open={dialog === 'credentials'}
        onOpenChange={(o) => !o && setDialog(null)}
        title={credForm.id ? t('catalog.dialog.editCredential') : t('catalog.dialog.newCredential')}
        submitLabel={t('common.save')}
        cancelLabel={t('common.cancel')}
        error={formError}
        pending={saving}
        onSubmit={handleSave}
      >
        <FormField label={t('catalog.field.name')}>
          <Input value={credForm.name ?? ''} onChange={(e) => setCredForm((p) => ({ ...p, name: e.target.value }))} />
        </FormField>
        {renderScopeFields(credForm.scope_type, credForm.scope_id, (sc) => setCredForm((p) => ({ ...p, ...sc })))}
        <div className="grid grid-cols-2 gap-3">
          <FormField label={t('catalog.field.kind')}>
            <Select value={credForm.kind ?? 'keychain'} onValueChange={(v) => setCredForm((p) => ({ ...p, kind: v as CredentialProfileRecord['kind'] }))}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="keychain">keychain</SelectItem>
                <SelectItem value="env_ref">env_ref</SelectItem>
                <SelectItem value="exec_provider">exec_provider</SelectItem>
              </SelectContent>
            </Select>
          </FormField>
          <FormField label={t('catalog.field.accessLevel')}>
            <Select value={credForm.access_level ?? 'read_only'} onValueChange={(v) => setCredForm((p) => ({ ...p, access_level: v as CredentialProfileRecord['access_level'] }))}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="read_only">read_only</SelectItem>
                <SelectItem value="read_write">read_write</SelectItem>
              </SelectContent>
            </Select>
          </FormField>
        </div>
        <FormField label={t('catalog.field.username')}>
          <Input value={credForm.username ?? ''} onChange={(e) => setCredForm((p) => ({ ...p, username: e.target.value }))} />
        </FormField>
        {credForm.kind === 'keychain' && (
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-muted-foreground">{t('catalog.field.secretHeader')}</span>
              <label className="flex cursor-pointer items-center gap-1.5 text-xs text-muted-foreground">
                <Switch checked={multilineSecret} onCheckedChange={setMultilineSecret} />
                <span>{t('catalog.field.multilineKey')}</span>
              </label>
            </div>
            {multilineSecret ? (
              <Textarea
                rows={5}
                className="font-mono text-xs"
                value={credForm.secret_value ?? ''}
                onChange={(e) => setCredForm((p) => ({ ...p, secret_value: e.target.value }))}
                placeholder={
                  credForm.id && credForm.has_secret
                    ? t('catalog.field.secretKeep')
                    : t('catalog.field.secretKeyPlaceholder')
                }
              />
            ) : (
              <PasswordInput
                autoFocus={Boolean(credForm.id && !credForm.has_secret)}
                value={credForm.secret_value ?? ''}
                onChange={(e) => setCredForm((p) => ({ ...p, secret_value: e.target.value }))}
                placeholder={
                  credForm.id && credForm.has_secret
                    ? t('catalog.field.secretKeep')
                    : t('catalog.field.secretPwdPlaceholder')
                }
                showLabel={t('catalog.addDb.passwordShow')}
                hideLabel={t('catalog.addDb.passwordHide')}
              />
            )}
          </div>
        )}
        {credForm.kind === 'env_ref' && (
          <FormField label={t('catalog.field.envVarName')}>
            <Input value={credForm.env_var_name ?? ''} onChange={(e) => setCredForm((p) => ({ ...p, env_var_name: e.target.value }))} placeholder="PROD_DB_PASSWORD" />
          </FormField>
        )}
        {credForm.kind === 'exec_provider' && (
          <FormField label={t('catalog.field.execCmd')}>
            <Input value={credForm.exec_command ?? ''} onChange={(e) => setCredForm((p) => ({ ...p, exec_command: e.target.value }))} placeholder="op read op://prod/db/password" />
          </FormField>
        )}
      </FormDialog>

      <FormDialog
        open={dialog === 'topology'}
        onOpenChange={(o) => !o && setDialog(null)}
        title={t('catalog.dialog.topologyTitle')}
        submitLabel={t('catalog.dialog.topologySubmit')}
        cancelLabel={t('common.cancel')}
        error={formError}
        pending={saving}
        onSubmit={handleSave}
        maxWidthClassName="sm:max-w-[680px]"
      >
        <FormField label={t('catalog.field.topologyText')}>
          <Textarea rows={14} className="font-mono text-xs" value={topologyText} onChange={(e) => setTopologyText(e.target.value)} />
        </FormField>
        <div className="flex justify-start">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              const blob = new Blob([topologyText], { type: 'application/yaml' })
              const url = URL.createObjectURL(blob)
              const a = document.createElement('a')
              a.href = url
              a.download = 'agent-dbctl-topology.yaml'
              a.click()
              URL.revokeObjectURL(url)
            }}
          >
            <Upload className="size-3.5" />
            {t('catalog.downloadYaml')}
          </Button>
        </div>
      </FormDialog>
    </>
  )
}
