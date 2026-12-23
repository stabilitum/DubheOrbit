import { useRef, useState } from 'react'
import { EntityDrawer } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { changePlatforms, type PlatformAction } from '@/lib/api/platforms'

export function PlatformBatch({
  action,
  names,
  session,
  close,
  saved
}: {
  action: PlatformAction
  names: string[]
  session: string | null
  close: () => void
  saved: () => void
}) {
  const [description, describe] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  const deleting = action === 'delete'
  const title = deleting ? '确认删除选型' : '批量编辑选型'
  const form = (
    <form
      className="grid gap-4 overflow-y-auto p-4"
      onSubmit={async event => {
        event.preventDefault()
        if (pending.current) return
        pending.current = true
        setBusy(true)
        setError('')
        try {
          await changePlatforms(names, action, description.trim(), session)
          saved()
        } catch (reason) {
          setError(reason instanceof Error ? reason.message : '提交失败')
        } finally {
          pending.current = false
          setBusy(false)
        }
      }}
    >
      <p className="break-words">
        已选 {names.length} 个选型：{names.join('、')}
      </p>
      {deleting ? (
        <p>删除后不能恢复；任一选型不可删除时将保留全部选型。</p>
      ) : (
        <label>
          统一修改备注
          <Input
            autoFocus
            required
            maxLength={1000}
            value={description}
            disabled={busy}
            onChange={e => describe(e.target.value)}
          />
        </label>
      )}
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
      <div className="flex justify-end gap-2">
        <Button type="button" variant="outline" disabled={busy} onClick={close}>
          取消
        </Button>
        <Button
          type="submit"
          variant={deleting ? 'destructive' : 'default'}
          disabled={busy || (!deleting && !description.trim())}
        >
          {busy ? '正在提交…' : deleting ? '确认删除' : '保存'}
        </Button>
      </div>
    </form>
  )
  return deleting ? (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !pending.current) close()
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        {form}
      </DialogContent>
    </Dialog>
  ) : (
    <EntityDrawer open title={title} closeDisabled={busy} canClose={() => !pending.current} onClose={close}>
      {form}
    </EntityDrawer>
  )
}
