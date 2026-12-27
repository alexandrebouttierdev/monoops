import { useConnectionStatus } from '../../hooks/useConnectionStatus'
import { StatusDot } from '../ui/StatusDot'

/** Freshness of the data on screen; its age moves every second, alone. */
export function ConnectionStatus() {
  const { tone, label, short } = useConnectionStatus()
  return (
    <span className="flex h-[26px] min-w-0 items-center gap-2 whitespace-nowrap rounded-full border border-line px-2.5 text-[12.5px] text-text-secondary">
      <StatusDot tone={tone} />
      <span className="truncate sm:hidden">{short}</span>
      <span className="hidden truncate sm:inline">{label}</span>
    </span>
  )
}
