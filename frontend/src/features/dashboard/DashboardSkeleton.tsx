const block = 'animate-pulse rounded-xl border border-line bg-card'

/** Shape of the overview while its first values arrive: nothing jumps after. */
export function DashboardSkeleton() {
  return (
    <div className="flex flex-col gap-5" role="status">
      <h1 className="sr-only">Vue d'ensemble</h1>
      <p className="sr-only">Chargement de la supervision…</p>
      <div className="flex items-center gap-[18px] px-0.5 pb-1" aria-hidden="true">
        <div className="h-[58px] w-[58px] rounded-full border-8 border-line-strong" />
        <div className="space-y-2">
          <div className="h-7 w-64 animate-pulse rounded-md bg-elevated" />
          <div className="h-4 w-80 max-w-full animate-pulse rounded-md bg-elevated" />
        </div>
      </div>
      <div className={`${block} h-[460px] sm:h-[352px]`} aria-hidden="true" />
      <div className="grid gap-4 xl:grid-cols-12" aria-hidden="true">
        <div className={`${block} h-[272px] xl:col-span-7`} />
        <div className={`${block} h-[272px] xl:col-span-5`} />
      </div>
    </div>
  )
}
