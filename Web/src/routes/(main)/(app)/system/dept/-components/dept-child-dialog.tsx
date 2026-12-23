import { useRef, useState, type FormEvent } from 'react'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle
} from '@/components/ui/dialog'
import { DepartmentCreateFields, readDepartmentFields } from '@/components/department-create-fields'
import { createDepartmentChild, type DeptResp } from '@/lib/api/dept'
import { getSessionId } from '@/lib/auth-session'

export function ChildDialog({
  parent,
  session,
  onClose,
  onSaved
}: {
  parent: DeptResp
  session: string | null
  onClose: () => void
  onSaved: () => void
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const pending = useRef(false)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending.current) return
    const form = new FormData(event.currentTarget)
    pending.current = true
    setBusy(true)
    setError('')
    try {
      await createDepartmentChild(parent.id, readDepartmentFields(form), session)
      if (session === getSessionId()) onSaved()
    } catch (e) {
      setError(e instanceof Error ? e.message : '新增部门失败')
    } finally {
      pending.current = false
      setBusy(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !pending.current) onClose()
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>新增部门</DialogTitle>
          <DialogDescription>上级部门：{parent.name}</DialogDescription>
        </DialogHeader>
        <form className="grid gap-4" onSubmit={submit}>
          <DepartmentCreateFields />
          {error && (
            <p role="alert" className="text-destructive">
              {error}
            </p>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={busy}>
              取消
            </Button>
            <Button type="submit" disabled={busy}>
              保存
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
