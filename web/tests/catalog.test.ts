import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { CredentialProfileRecord, EnvironmentRecord, TargetDetail } from '../src/api.ts'
import {
  ALL_SYSTEMS,
  DEFAULT_ENGINE_PORTS,
  EMPTY_DB_FORM,
  defaultAccessForEnvironment,
  filterCatalogTargets,
  isDatabaseConnectionModified,
  isDatabaseCredentialModified,
  resolveEditingPrimaryCredential,
} from '../src/components/catalog/types.ts'

function makeTargetDetail(overrides: {
  id?: string
  ref?: string
  alias?: string
  database_name?: string
  owner_system_id?: string
  linked_system_ids?: string[]
  ro_credential_id?: string
  rw_credential_id?: string
  engine?: string
  host?: string
  port?: number
  network_profile_id?: string
  tls_mode?: string
  owner_slug?: string
}): TargetDetail {
  return {
    target: {
      id: overrides.id ?? 't1',
      ref: overrides.ref ?? 'orders/prod/main',
      alias: overrides.alias ?? 'prod-orders',
      database_name: overrides.database_name ?? 'orders',
      owner_system_id: overrides.owner_system_id ?? 'sys-1',
      linked_system_ids: overrides.linked_system_ids ?? [],
      environment_id: 'env-prod',
      instance_id: 'inst-1',
      ro_credential_id: overrides.ro_credential_id ?? '',
      rw_credential_id: overrides.rw_credential_id ?? '',
      status: 'active',
    } as TargetDetail['target'],
    instance: {
      id: 'inst-1',
      name: 'pg-main',
      engine: overrides.engine ?? 'postgres',
      host: overrides.host ?? '127.0.0.1',
      port: overrides.port ?? 5432,
      role: 'standalone',
      network_profile_id: overrides.network_profile_id ?? '',
      tls_mode: overrides.tls_mode ?? 'prefer',
    } as TargetDetail['instance'],
    owner_system: {
      id: overrides.owner_system_id ?? 'sys-1',
      slug: overrides.owner_slug ?? 'orders',
      name: 'Orders',
    } as TargetDetail['owner_system'],
  } as TargetDetail
}

describe('catalog pure state helpers', () => {
  it('filters targets by owner system, linked system, and case-insensitive search query', () => {
    const t1 = makeTargetDetail({
      id: 't1',
      ref: 'orders/prod/main',
      alias: 'prod-orders',
      database_name: 'orders_db',
      owner_system_id: 'sys-orders',
      linked_system_ids: ['sys-billing'],
      host: 'pg-orders.example.com',
      owner_slug: 'orders',
    })
    const t2 = makeTargetDetail({
      id: 't2',
      ref: 'analytics/dev/warehouse',
      alias: 'dev-dw',
      database_name: 'warehouse',
      owner_system_id: 'sys-analytics',
      host: 'ch-dev.example.com',
      owner_slug: 'analytics',
    })

    assert.equal(filterCatalogTargets([t1, t2], ALL_SYSTEMS, '').length, 2)
    assert.deepEqual(
      filterCatalogTargets([t1, t2], 'sys-billing', '').map((d) => d.target.id),
      ['t1'],
    )
    assert.deepEqual(
      filterCatalogTargets([t1, t2], ALL_SYSTEMS, 'CH-DEV').map((d) => d.target.id),
      ['t2'],
    )
    assert.deepEqual(
      filterCatalogTargets([t1, t2], 'sys-orders', 'warehouse').map((d) => d.target.id),
      [],
    )
  })

  it('maps environment safety tiers to default access levels', () => {
    const envs = [
      { id: 'e1', code: 'dev', name: 'Dev', safety_tier: 'yolo' },
      { id: 'e2', code: 'prod', name: 'Prod', safety_tier: 'strict' },
    ] as EnvironmentRecord[]

    assert.equal(defaultAccessForEnvironment(envs, 'dev'), 'read_write')
    assert.equal(defaultAccessForEnvironment(envs, 'prod'), 'read_only')
    assert.equal(defaultAccessForEnvironment(envs, 'unknown'), 'read_only')
  })

  it('resolves single primary credential and returns null when split RO/RW credentials differ', () => {
    const roCred = { id: 'c-ro', name: 'ro', access_level: 'read_only' } as CredentialProfileRecord
    const rwCred = { id: 'c-rw', name: 'rw', access_level: 'read_write' } as CredentialProfileRecord
    const credMap = new Map<string, CredentialProfileRecord>([
      ['c-ro', roCred],
      ['c-rw', rwCred],
    ])

    const single = makeTargetDetail({ ro_credential_id: 'c-ro' })
    assert.equal(resolveEditingPrimaryCredential(single, credMap)?.id, 'c-ro')

    const split = makeTargetDetail({ ro_credential_id: 'c-ro', rw_credential_id: 'c-rw' })
    assert.equal(resolveEditingPrimaryCredential(split, credMap), null)
  })

  it('detects connection modifications accurately including sqlite port/tls normalization', () => {
    const pgTarget = makeTargetDetail({ engine: 'postgres', host: '127.0.0.1', port: 5432, tls_mode: 'prefer' })
    const unchangedForm = { ...EMPTY_DB_FORM, engine: 'postgres', host: '127.0.0.1', port: 5432, tlsMode: 'prefer' }
    assert.equal(isDatabaseConnectionModified(pgTarget, unchangedForm), false)
    assert.equal(isDatabaseConnectionModified(pgTarget, { ...unchangedForm, port: 5433 }), true)

    const sqliteTarget = makeTargetDetail({ engine: 'sqlite', host: '/tmp/app.db', port: 0, tls_mode: '' })
    const sqliteForm = { ...EMPTY_DB_FORM, engine: 'sqlite', host: '/tmp/app.db', port: 5432, tlsMode: 'require' }
    assert.equal(isDatabaseConnectionModified(sqliteTarget, sqliteForm), false)
    assert.equal(DEFAULT_ENGINE_PORTS.sqlite, 0)
  })

  it('detects inline credential modifications and ignores sqlite or existing-cred mode', () => {
    const target = makeTargetDetail({ engine: 'postgres', ro_credential_id: 'c1' })
    const cred = { id: 'c1', username: 'app_ro', access_level: 'read_only' } as CredentialProfileRecord
    const base = { ...EMPTY_DB_FORM, credMode: 'inline' as const, user: 'app_ro', access_level: 'read_only' as const, secret_value: '' }

    assert.equal(isDatabaseCredentialModified(target, base, cred), false)
    assert.equal(isDatabaseCredentialModified(target, { ...base, secret_value: 'rotated' }, cred), true)
    assert.equal(isDatabaseCredentialModified(target, { ...base, user: 'app_rw' }, cred), true)
    assert.equal(isDatabaseCredentialModified(target, { ...base, credMode: 'existing', secret_value: 'x' }, cred), false)
    assert.equal(isDatabaseCredentialModified(target, { ...base, engine: 'sqlite', secret_value: 'x' }, cred), false)
  })
})
