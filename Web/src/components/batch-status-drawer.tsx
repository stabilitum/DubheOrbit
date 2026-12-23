import { ChoiceField } from '@/components/choice-field'
import { useRef, useState } from 'react'
import { EntityDrawer } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'

export type BatchChange<T> = { kind: 'status' | 'delete'; rows: T[] }

export function BatchStatusDrawer<T extends { name: string }>({
  subject,
  deleteDescription,
  update,
  change,
  close,
  refresh
}: {
  subject: string
  deleteDescription: string
  update: (row: T, enabled: boolean | null) => Promise<void>
  change: BatchChange<T>
  close: () => void
  refresh: () => void
}) {
  const [remaining, setRemaining] = useState(change.rows)
  const [status, set] = useState('')
  const [busy, working] = useState(false)
  const lock = useRef(false)
  const [error, fail] = useState('')
  async function apply() {
    if (lock.current || (!status && change.kind === 'status')) return
    lock.current = true
    working(true)
    fail('')
    let n = 0
    try {
      for (const r of remaining) {
        await update(r, change.kind === 'delete' ? null : status === 'enabled')
        n++
      }
      close()
    } catch (err) {
      setRemaining(remaining.slice(n))
      fail(
        `已处理 ${change.rows.length - remaining.length + n} 项；${remaining[n]?.name}：${err instanceof Error ? err.message : '请求失败'}`
      )
    } finally {
      lock.current = false
      working(false)
      refresh()
    }
  }
  return (
    <EntityDrawer
      open
      title={change.kind === 'delete' ? `确认删除${subject}` : `批量编辑${subject}`}
      onClose={close}
      closeDisabled={busy}
    >
      <div className="grid gap-4 overflow-auto p-4">
        <p>{remaining.map(r => r.name).join('、')}</p>
        {change.kind === 'status' ? (
          <label>
            变更状态{' '}
            <ChoiceField
              aria-label="变更状态"
              disabled={busy}
              value={status}
              onValueChange={value => set(value)}
              options={[
                { value: '', label: '请选择' },
                { value: 'enabled', label: '启用' },
                { value: 'disabled', label: '停用' }
              ]}
            />
          </label>
        ) : (
          <p>{deleteDescription}</p>
        )}
        {error && <p role="alert">{error}</p>}
        <Button disabled={busy || (change.kind === 'status' && !status)} onClick={() => void apply()}>
          {change.kind === 'delete' ? '确认删除' : '保存'}
        </Button>
      </div>
    </EntityDrawer>
  )
}
