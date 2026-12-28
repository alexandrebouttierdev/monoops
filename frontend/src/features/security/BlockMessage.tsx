import { CircleCheck, Hourglass } from 'lucide-react'

/** Said in a block in place of its numbers: nothing known yet, or a true zero. */
export function BlockMessage({
  kind,
  title,
  text,
}: {
  kind: 'unknown' | 'quiet'
  title: string
  text: string
}) {
  const Icon = kind === 'quiet' ? CircleCheck : Hourglass
  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-1 rounded-md bg-inset px-4 py-7 text-center">
      <Icon className="mb-1 h-5 w-5 text-text-muted" aria-hidden="true" />
      <strong className="font-semibold text-text-primary">{title}</strong>
      <span className="text-pretty text-[13px] text-text-secondary">{text}</span>
    </div>
  )
}
