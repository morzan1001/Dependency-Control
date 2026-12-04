import { ExternalLink, type LucideIcon } from 'lucide-react'
import { Badge, type BadgeProps } from '@/components/ui/badge'
import { advisoryUrl } from '@/lib/finding-utils'
import { cn } from '@/lib/utils'

interface AdvisoryLinkProps {
  readonly id: string
  readonly href?: string | null
  readonly variant?: BadgeProps['variant']
  readonly label?: string
  readonly icon?: LucideIcon
  readonly className?: string
}

export function AdvisoryLink({ id, href, variant = 'outline', label = id, icon: Icon, className }: AdvisoryLinkProps) {
  const link = href || advisoryUrl(id)
  // The filled variants bring their own hover colour; only outline needs one.
  const badge = (
    <Badge
      variant={variant}
      title={label}
      className={cn('min-w-0 max-w-full', link && 'cursor-pointer', link && variant === 'outline' && 'hover:bg-muted', className)}
    >
      {Icon && <Icon className="h-3 w-3 mr-1 shrink-0" />}
      <span className="min-w-0 truncate">{label}</span>
      {link && <ExternalLink className="h-3 w-3 ml-1 shrink-0" />}
    </Badge>
  )
  if (!link) return badge
  return (
    <a
      href={link}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex max-w-full items-center"
      // A dialog's portal still bubbles React clicks to the row or card that opened it.
      onClick={(e) => e.stopPropagation()}
    >
      {badge}
    </a>
  )
}
