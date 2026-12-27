import { CircleArrowUp, Loader2, RotateCw } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useUpdateNotice } from '../../hooks/useUpdateNotice'
import { cn } from '../../lib/cn'

/** Update signal at the bottom of the navigation; nothing when up to date. */
export function UpdateNotice({
  collapsed,
  onNavigate,
}: {
  collapsed: boolean
  onNavigate: () => void
}) {
  const { notice, reload } = useUpdateNotice()
  if (!notice) return null

  const className = cn(
    'mx-3 my-3 flex min-h-9 items-center gap-2.5 rounded-md bg-info/12 px-2.5 py-2 text-left text-[13px] font-medium text-info-ink transition-colors hover:bg-info/20',
    collapsed && 'lg:justify-center lg:px-0',
  )
  const label = <span className={cn('min-w-0', collapsed && 'lg:sr-only')}>{notice.label}</span>
  const title = collapsed ? notice.label : undefined

  if (notice.kind === 'reload') {
    return (
      <button type="button" onClick={reload} className={className} title={title}>
        <RotateCw className="h-4 w-4 shrink-0" aria-hidden="true" />
        {label}
      </button>
    )
  }
  return (
    <Link to="/settings" onClick={onNavigate} className={className} title={title}>
      {notice.kind === 'running' ? (
        <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
      ) : (
        <CircleArrowUp className="h-4 w-4 shrink-0" aria-hidden="true" />
      )}
      {label}
    </Link>
  )
}
