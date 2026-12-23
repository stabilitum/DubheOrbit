import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'

type Choice = { value: string; label: string; disabled?: boolean }

interface ChoiceFieldProps {
  options: readonly Choice[]
  value?: string
  defaultValue?: string
  name?: string
  disabled?: boolean
  required?: boolean
  className?: string
  'aria-label'?: string
  onValueChange?: (value: string) => void
}

/** 表单和筛选栏共享的单选字段，值与选项文字分离，命名字段可直接经 FormData 提交。 */
export function ChoiceField({ options, onValueChange, className, 'aria-label': label, ...props }: ChoiceFieldProps) {
  return (
    <Select
      items={options}
      {...props}
      onValueChange={value => {
        if (value !== null) onValueChange?.(value)
      }}
    >
      <SelectTrigger className={className} aria-label={label}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent align="start" alignItemWithTrigger={false} className="w-auto max-w-md min-w-(--anchor-width)">
        {options.map(option => (
          <SelectItem key={option.value} value={option.value} disabled={option.disabled} data-value={option.value}>
            {option.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}
