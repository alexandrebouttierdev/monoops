import { cn } from '../../lib/cn'

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger'
export type ButtonSize = 'sm' | 'md'

const variants: Record<ButtonVariant, string> = {
  primary: 'border border-transparent bg-accent font-semibold text-on-accent hover:bg-accent/85',
  secondary: 'border border-line-strong bg-card text-text-primary hover:bg-elevated',
  ghost: 'border border-transparent text-text-secondary hover:bg-elevated hover:text-text-primary',
  danger: 'border border-transparent bg-danger/12 text-danger-ink hover:bg-danger/20',
}

const sizes: Record<ButtonSize, string> = {
  sm: 'h-8 gap-1.5 px-3 text-[13px]',
  md: 'h-9 gap-2 px-3.5 text-sm',
}

/** Look of a button, also worn by the links that act as one. */
export function buttonClass(variant: ButtonVariant, size: ButtonSize): string {
  return cn(
    'inline-flex items-center justify-center whitespace-nowrap rounded-md font-medium transition-colors',
    variants[variant],
    sizes[size],
  )
}
