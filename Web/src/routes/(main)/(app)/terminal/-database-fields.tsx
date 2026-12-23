import { ChoiceField } from '@/components/choice-field'

export type DbCall = (action: string, args?: Record<string, string | number>) => Promise<unknown>
export type Run = (job: () => Promise<void>) => void
export function Choice({
  label,
  value,
  options,
  change
}: {
  label: string
  value: string
  options: string[]
  change: (value: string) => void
}) {
  return (
    <label>
      {label}
      <ChoiceField
        value={value}
        onValueChange={value => change(value)}
        aria-label={label}
        options={[{ value: '', label: '请选择' }, ...options.map(name => ({ value: name, label: name }))]}
      />
    </label>
  )
}
