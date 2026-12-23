import { useEffect, useState, useRef, type FormEvent } from 'react'
import { EntityDrawer } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { changeNode, type PlatformNode } from '@/lib/api/platform-nodes'

export function NodeChanges({
  kind,
  targets,
  session,
  close,
  refresh
}: {
  kind: 'delete' | 'update'
  targets: PlatformNode[]
  session: string | null
  close: () => void
  refresh: () => void
}) {
  const [remaining, setRemaining] = useState(targets)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const lock = useRef(false)
  const pending = useRef<AbortController | null>(null)
  useEffect(() => () => pending.current?.abort(), [])
  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (lock.current) return
    const form = new FormData(event.currentTarget)
    const location = String(form.get('location') ?? '').trim()
    const description = String(form.get('description') ?? '').trim()
    if (kind === 'update' && !location && !description) {
      setError('请至少填写一项')
      return
    }
    if (kind === 'delete' && remaining.some(n => n.id === 'node-local')) {
      setError('不能删除本地节点')
      return
    }
    lock.current = true
    setBusy(true)
    setError('')
    const controller = new AbortController()
    pending.current = controller
    let index = 0
    try {
      for (const node of remaining) {
        if (kind === 'delete') await changeNode(session, { kind, id: node.id }, controller.signal)
        else if (location || node.id !== 'node-local')
          await changeNode(
            session,
            {
              kind,
              id: node.id,
              data: { ...(location && { location }), ...(description && node.id !== 'node-local' && { description }) }
            },
            controller.signal
          )
        index++
      }
      if (!controller.signal.aborted) {
        refresh()
        close()
      }
    } catch (err) {
      if (controller.signal.aborted) return
      refresh()
      setError(
        `已处理 ${targets.length - remaining.length + index} 项；${remaining[index]?.name}：${err instanceof Error ? err.message : '操作失败'}`
      )
      setRemaining(remaining.slice(index))
    } finally {
      lock.current = false
      pending.current = null
      if (!controller.signal.aborted) setBusy(false)
    }
  }
  return (
    <EntityDrawer open title={kind === 'delete' ? '删除节点' : '批量编辑节点'} onClose={close} closeDisabled={busy}>
      <form onSubmit={apply} className="grid content-start gap-4 overflow-auto p-4">
        <p>{kind === 'delete' ? '确认删除以下节点？' : '空白字段保留原值；本地节点只可修改位置。'}</p>
        <p>{remaining.map(n => n.name).join('、')}</p>
        {kind === 'update' && (
          <>
            <label>
              所在位置
              <Input name="location" maxLength={128} />
            </label>
            <label>
              备注
              <Input name="description" maxLength={1000} disabled={remaining.every(n => n.id === 'node-local')} />
            </label>
          </>
        )}
        {error && <p role="alert">{error}</p>}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" disabled={busy} onClick={close}>
            取消
          </Button>
          <Button type="submit" disabled={busy}>
            {kind === 'delete' ? '确认删除' : '保存'}
          </Button>
        </div>
      </form>
    </EntityDrawer>
  )
}
