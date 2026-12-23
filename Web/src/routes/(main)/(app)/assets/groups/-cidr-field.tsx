import { useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { appendCidrs } from '@/lib/api/asset-groups'

export type Tags = { values: string[]; draft: string }
export function CidrField({ label, value, change }: { label: string; value: Tags; change: (next: Tags) => void }) {
  const input = useRef<HTMLInputElement>(null)
  const [error, setError] = useState('')
  return (
    <div className="grid gap-1">
      <span>{label}</span>
      <div
        className="group flex flex-wrap items-center gap-1 rounded-md border px-2 py-1 focus-within:border-ring"
        onClick={() => input.current?.focus()}
      >
        {value.values.map(tag => (
          <span key={tag} className="flex items-center gap-1 rounded bg-muted px-2 py-1">
            {tag}
            <button
              type="button"
              aria-label={`移除 ${tag}`}
              onClick={() => {
                setError('')
                change({ ...value, values: value.values.filter(other => other !== tag) })
              }}
            >
              ×
            </button>
          </span>
        ))}
        <input
          ref={input}
          aria-label={label}
          className="min-w-28 flex-1 border-0 bg-transparent outline-none"
          value={value.draft}
          placeholder="输入网段后按回车"
          onChange={e => {
            setError('')
            change({ ...value, draft: e.target.value })
          }}
          onKeyDown={e => {
            if (e.nativeEvent.isComposing || e.key !== 'Enter') return
            e.preventDefault()
            try {
              change({ values: appendCidrs(value.values, value.draft), draft: '' })
              setError('')
            } catch (err) {
              setError((err as Error).message)
            }
          }}
        />
        {(value.values.length > 0 || value.draft) && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            aria-label={`清除${label}`}
            className="opacity-0 group-focus-within:opacity-100 group-hover:opacity-100"
            onClick={() => {
              change({ values: [], draft: '' })
              setError('')
            }}
          >
            清除
          </Button>
        )}
      </div>
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
    </div>
  )
}
