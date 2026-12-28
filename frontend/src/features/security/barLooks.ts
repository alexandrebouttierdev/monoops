import type { BarLevel } from '../../lib/securityModule'

/** Colour of a weight, the same in the bars of a period and of a split. */
export const barFills: Record<BarLevel, string> = {
  severe: 'bg-danger',
  medium: 'bg-warning',
  other: 'bg-text-muted/70',
}
