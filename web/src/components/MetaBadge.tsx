import { CatalogBadge } from '@x0c/ui'
import type { DisplayMetaItem } from '../api'
import { resolveDisplayItem } from '../lib/catalog'
import { useI18n } from '../lib/i18n'

export function MetaBadge({ items, code }: { items?: DisplayMetaItem[]; code: string }) {
  const { locale } = useI18n()
  const { label, color } = resolveDisplayItem(items, code, locale)
  return (
    <CatalogBadge
      source={[{ code, label, color }]}
      code={code}
      locale={locale}
      variant="tinted"
    />
  )
}
