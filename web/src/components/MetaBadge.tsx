import type { DisplayMetaItem } from '../api'
import { resolveDisplayItem } from '../lib/catalog'
import { useI18n } from '../lib/i18n'

export function MetaBadge({ items, code }: { items?: DisplayMetaItem[]; code: string }) {
  const { locale } = useI18n()
  const { label, color } = resolveDisplayItem(items, code, locale)
  return (
    <span
      title={label}
      className="inline-flex max-w-full min-w-0 items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap"
      style={{
        borderColor: `${color}40`,
        backgroundColor: `${color}14`,
        color,
      }}
    >
      <span className="size-1.5 shrink-0 rounded-full" style={{ backgroundColor: color }} />
      <span className="min-w-0 truncate">{label}</span>
    </span>
  )
}
