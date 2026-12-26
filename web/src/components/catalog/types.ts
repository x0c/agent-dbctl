import type {
  CredentialProfileRecord,
  EnvironmentRecord,
  InstanceRecord,
  TargetDetail,
  TargetRecord,
} from '../../api'

export type CatalogSubTab = 'targets' | 'systems' | 'instances' | 'networks' | 'credentials'
export type PrimaryTab = 'targets' | 'systems'
export type ResourceKind = 'instances' | 'networks' | 'credentials'
export type DialogKind = 'database' | 'systems' | 'instances' | 'networks' | 'credentials' | 'topology'

export const ALL_SYSTEMS = '__all__'

export const DEFAULT_ENGINE_PORTS: Record<string, number> = {
  postgres: 5432,
  opengauss: 5432,
  gaussdb: 5432,
  gaussdb_dws: 8000,
  vastbase: 5432,
  mogdb: 5432,
  gbase8c: 5432,
  kingbase: 54321,
  kingbase8: 54321,
  kingbasees: 54321,
  highgo: 5866,
  uxdb: 52025,
  opentenbase: 11000,
  kwdb: 26257,
  dameng: 5236,
  dm: 5236,
  dm8: 5236,
  tdengine: 6041,
  mysql: 3306,
  tidb: 4000,
  oceanbase: 2883,
  oceanbase_mysql: 2883,
  polardb: 3306,
  tdsql: 3306,
  goldendb: 3306,
  greatsql: 3306,
  gbase: 5258,
  gbase8a: 5258,
  doris: 9030,
  selectdb: 9030,
  starrocks: 9030,
  mongodb: 27017,
  redis: 6379,
  clickhouse: 9000,
  mssql: 1433,
  oracle: 1521,
  elasticsearch: 9200,
  easysearch: 9200,
  sqlite: 0,
}

export interface DatabaseFormState {
  dsn: string
  engine: string
  host: string
  port: number
  database: string
  systemChoice: string
  newSystemSlug: string
  linkedSystemIds: string[]
  env: string
  alias: string
  ref: string
  description: string
  status: TargetRecord['status']
  instanceChoice: string
  network: string
  tlsMode: string
  credMode: 'inline' | 'existing'
  user: string
  secret_value: string
  access_level: 'read_only' | 'read_write'
  roCredId: string
  rwCredId: string
  testOnSave: boolean
}

export interface SystemFormState {
  id: string
  slug: string
  name: string
  owner: string
  description: string
  tags: string
  workspace_paths: string
  git_remotes: string
}

export interface DiscoverSheetState {
  instance: InstanceRecord
  credentialId: string
  databases: string[]
  loading: boolean
  error: string | null
}

export const EMPTY_DB_FORM: DatabaseFormState = {
  dsn: '',
  engine: 'postgres',
  host: '127.0.0.1',
  port: 5432,
  database: '',
  systemChoice: '__new__',
  newSystemSlug: '',
  linkedSystemIds: [],
  env: 'dev',
  alias: '',
  ref: '',
  description: '',
  status: 'active',
  instanceChoice: '__auto__',
  network: '',
  tlsMode: '',
  credMode: 'inline',
  user: '',
  secret_value: '',
  access_level: 'read_only',
  roCredId: '',
  rwCredId: '',
  testOnSave: false,
}

export function filterCatalogTargets(
  targets: TargetDetail[],
  systemFilter: string,
  searchQuery: string,
): TargetDetail[] {
  const q = searchQuery.trim().toLowerCase()
  return targets.filter((d) => {
    if (
      systemFilter !== ALL_SYSTEMS &&
      d.target.owner_system_id !== systemFilter &&
      !(d.target.linked_system_ids ?? []).includes(systemFilter)
    ) {
      return false
    }
    if (!q) return true
    const hay = `${d.target.ref} ${d.target.alias ?? ''} ${d.target.database_name} ${d.instance?.host ?? ''} ${d.owner_system?.slug ?? ''}`.toLowerCase()
    return hay.includes(q)
  })
}

export function defaultAccessForEnvironment(
  envs: EnvironmentRecord[],
  envCode: string,
): 'read_only' | 'read_write' {
  const matched = envs.find((e) => e.code === envCode)
  return matched?.safety_tier === 'yolo' ? 'read_write' : 'read_only'
}

export function resolveEditingPrimaryCredential(
  editingTarget: TargetDetail | null,
  credById: Map<string, CredentialProfileRecord>,
): CredentialProfileRecord | null {
  if (!editingTarget) return null
  const roId = editingTarget.target.ro_credential_id
  const rwId = editingTarget.target.rw_credential_id
  if (roId && rwId && roId !== rwId) return null
  const id = rwId || roId
  if (!id) return null
  return credById.get(id) ?? editingTarget.rw_credential ?? editingTarget.ro_credential ?? null
}

export function isDatabaseConnectionModified(
  editingTarget: TargetDetail | null,
  dbForm: DatabaseFormState,
): boolean {
  if (!editingTarget?.instance) return false
  const orig = editingTarget.instance
  const curPort = dbForm.engine === 'sqlite' ? 0 : dbForm.port
  const curTls = dbForm.engine === 'sqlite' ? '' : dbForm.tlsMode
  const curNet = dbForm.engine === 'sqlite' ? '' : dbForm.network
  return (
    orig.engine !== dbForm.engine ||
    orig.host !== dbForm.host.trim() ||
    (orig.port || 0) !== (curPort || 0) ||
    (orig.network_profile_id ?? '') !== curNet ||
    (orig.tls_mode ?? '') !== curTls
  )
}

export function isDatabaseCredentialModified(
  editingTarget: TargetDetail | null,
  dbForm: DatabaseFormState,
  editingPrimaryCred: CredentialProfileRecord | null,
): boolean {
  if (!editingTarget || dbForm.credMode !== 'inline' || dbForm.engine === 'sqlite') return false
  if (!editingPrimaryCred) {
    return dbForm.user.trim() !== '' || dbForm.secret_value !== ''
  }
  return (
    (editingPrimaryCred.username ?? '') !== dbForm.user.trim() ||
    editingPrimaryCred.access_level !== dbForm.access_level ||
    dbForm.secret_value !== ''
  )
}
