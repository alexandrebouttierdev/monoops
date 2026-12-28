/** A ranking with proportional bars; the number is always written. */
export function RankedList({
  items,
}: {
  items: Array<{ name: string; value: string; share: number }>
}) {
  return (
    <ol className="flex flex-col gap-[11px]">
      {items.map((item) => (
        <li key={item.name} className="flex flex-col gap-[5px]">
          <span className="flex items-baseline justify-between gap-3">
            <span className="min-w-0 break-words font-mono text-[12.5px]">{item.name}</span>
            <strong className="text-[13px] font-semibold">{item.value}</strong>
          </span>
          <span className="h-1 rounded-sm bg-elevated" aria-hidden="true">
            <span
              className="block h-1 rounded-sm bg-text-muted/70"
              style={{ width: `${item.share * 100}%` }}
            />
          </span>
        </li>
      ))}
    </ol>
  )
}
