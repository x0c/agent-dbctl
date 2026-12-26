import {
  Button,
  type ColumnDef,
  DataTable,
  FormField,
  LoadingButton,
  Notice,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Sheet,
  SheetBody,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from '@x0c/ui'
import { Plus, RefreshCw } from 'lucide-react'
import type { Dispatch, SetStateAction } from 'react'
import type {
  CredentialProfileRecord,
  InstanceRecord,
  NetworkProfileRecord,
} from '../../api'
import { useI18n, useTablePaginationLabels } from '../../lib/i18n'
import type { DiscoverSheetState, ResourceKind } from './types'

export interface CatalogResourceSheetsProps {
  resourceSheet: ResourceKind | null
  setResourceSheet: Dispatch<SetStateAction<ResourceKind | null>>
  discoverSheet: DiscoverSheetState | null
  setDiscoverSheet: Dispatch<SetStateAction<DiscoverSheetState | null>>
  instances: InstanceRecord[]
  networks: NetworkProfileRecord[]
  credentials: CredentialProfileRecord[]
  instanceColumns: ColumnDef<InstanceRecord, unknown>[]
  netColumns: ColumnDef<NetworkProfileRecord, unknown>[]
  credColumns: ColumnDef<CredentialProfileRecord, unknown>[]
  openResourceCreate: (kind: ResourceKind) => void
  runDiscover: (inst: InstanceRecord, credId: string) => Promise<void>
  openAttachDiscovered: (inst: InstanceRecord, dbName: string, credId: string) => void
}

export function CatalogResourceSheets(props: CatalogResourceSheetsProps) {
  const { t } = useI18n()
  const paginationLabels = useTablePaginationLabels()
  const {
    resourceSheet,
    setResourceSheet,
    discoverSheet,
    setDiscoverSheet,
    instances,
    networks,
    credentials,
    instanceColumns,
    netColumns,
    credColumns,
    openResourceCreate,
    runDiscover,
    openAttachDiscovered,
  } = props

  return (
    <>
      <Sheet open={Boolean(resourceSheet)} onOpenChange={(o) => !o && setResourceSheet(null)}>
        <SheetContent className="w-full sm:max-w-3xl">
          <SheetHeader>
            <SheetTitle>
              {resourceSheet === 'instances' && t('catalog.resources.instances', { count: instances.length })}
              {resourceSheet === 'networks' && t('catalog.resources.networks', { count: networks.length })}
              {resourceSheet === 'credentials' && t('catalog.resources.credentials', { count: credentials.length })}
            </SheetTitle>
          </SheetHeader>
          <SheetBody>
            {resourceSheet && (
              <>
                {resourceSheet === 'instances' && (
                  <DataTable
                    columns={instanceColumns}
                    data={instances}
                    fixedLayout
                    tableClassName="min-w-[840px]"
                    paginationLabels={paginationLabels}
                    searchPlaceholder={t('common.search')}
                    searchClearLabel={t('common.clearSearch')}
                    emptyLabel={t('catalog.empty.instances')}
                    toolbarRight={
                      <Button size="sm" onClick={() => openResourceCreate('instances')}>
                        <Plus className="size-3.5" />
                        {t('catalog.resources.newInstance')}
                      </Button>
                    }
                  />
                )}
                {resourceSheet === 'networks' && (
                  <DataTable
                    columns={netColumns}
                    data={networks}
                    fixedLayout
                    tableClassName="min-w-[640px]"
                    paginationLabels={paginationLabels}
                    searchPlaceholder={t('common.search')}
                    searchClearLabel={t('common.clearSearch')}
                    emptyLabel={t('catalog.empty.networks')}
                    toolbarRight={
                      <Button size="sm" onClick={() => openResourceCreate('networks')}>
                        <Plus className="size-3.5" />
                        {t('catalog.resources.newNetwork')}
                      </Button>
                    }
                  />
                )}
                {resourceSheet === 'credentials' && (
                  <DataTable
                    columns={credColumns}
                    data={credentials}
                    fixedLayout
                    tableClassName="min-w-[680px]"
                    paginationLabels={paginationLabels}
                    searchPlaceholder={t('common.search')}
                    searchClearLabel={t('common.clearSearch')}
                    emptyLabel={t('catalog.empty.credentials')}
                    toolbarRight={
                      <Button size="sm" onClick={() => openResourceCreate('credentials')}>
                        <Plus className="size-3.5" />
                        {t('catalog.resources.newCredential')}
                      </Button>
                    }
                  />
                )}
              </>
            )}
          </SheetBody>
        </SheetContent>
      </Sheet>

      <Sheet open={Boolean(discoverSheet)} onOpenChange={(o) => !o && setDiscoverSheet(null)}>
        <SheetContent>
          <SheetHeader>
            <SheetTitle>{t('catalog.discoverTitle', { name: discoverSheet?.instance.name ?? '' })}</SheetTitle>
          </SheetHeader>
          <SheetBody>
            {discoverSheet && (
              <div className="space-y-3">
                <div className="flex items-end gap-2">
                  <div className="flex-1">
                    <FormField label={t('catalog.field.credential')}>
                      <Select
                        value={discoverSheet.credentialId || '__none'}
                        onValueChange={(v) => {
                          const cid = v === '__none' ? '' : v
                          void runDiscover(discoverSheet.instance, cid)
                        }}
                      >
                        <SelectTrigger><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="__none">{t('common.none')}</SelectItem>
                          {credentials.map((c) => (
                            <SelectItem key={c.id} value={c.id}>{c.name} ({c.access_level})</SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </FormField>
                  </div>
                  <LoadingButton
                    size="sm"
                    variant="outline"
                    pending={discoverSheet.loading}
                    onClick={() => void runDiscover(discoverSheet.instance, discoverSheet.credentialId)}
                  >
                    <RefreshCw className="size-3.5" />
                    {t('catalog.scan')}
                  </LoadingButton>
                </div>

                {discoverSheet.error && <Notice tone="error">{discoverSheet.error}</Notice>}

                <div className="space-y-2">
                  {discoverSheet.databases.map((dbName) => (
                    <div key={dbName} className="flex items-center justify-between rounded-md border border-border px-3 py-2">
                      <span className="truncate font-mono text-xs">{dbName}</span>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => openAttachDiscovered(discoverSheet.instance, dbName, discoverSheet.credentialId)}
                      >
                        {t('catalog.attach')}
                      </Button>
                    </div>
                  ))}
                  {!discoverSheet.loading && !discoverSheet.error && discoverSheet.databases.length === 0 && (
                    <div className="py-6 text-center text-xs text-muted-foreground">{t('catalog.noDiscovered')}</div>
                  )}
                </div>
              </div>
            )}
          </SheetBody>
        </SheetContent>
      </Sheet>
    </>
  )
}
