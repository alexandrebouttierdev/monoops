import { CircleAlert, CircleCheck, Clock, Minus } from 'lucide-react'
import { cn } from '../../lib/cn'
import type { TestStepRow } from '../../lib/securitySource'

const looks = {
  ok: { icon: CircleCheck, tone: 'text-success', said: 'réussie' },
  failed: { icon: CircleAlert, tone: 'text-danger', said: 'en échec' },
  skipped: { icon: Minus, tone: 'text-text-muted', said: 'non vérifiée' },
  waiting: { icon: Clock, tone: 'text-text-muted', said: 'en attente' },
}

/** The checks of a source, one by one: which one failed, and what to do. */
export function TestSteps({ steps }: { steps: TestStepRow[] }) {
  return (
    <ol className="flex flex-col">
      {steps.map((step) => {
        const { icon: Icon, tone, said } = looks[step.status]
        return (
          <li key={step.name} className="flex gap-3 border-t border-line py-2.5">
            <Icon className={cn('mt-0.5 h-[17px] w-[17px] shrink-0', tone)} aria-hidden="true" />
            <span className="flex min-w-0 flex-col gap-px">
              <strong className="text-[13.5px] font-semibold text-text-primary">
                {step.name}
                <span className="sr-only">, {said}</span>
              </strong>
              <span className="break-words text-[13px] text-text-secondary">{step.detail}</span>
            </span>
          </li>
        )
      })}
    </ol>
  )
}
