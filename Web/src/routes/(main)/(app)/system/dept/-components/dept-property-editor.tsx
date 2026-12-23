import { useRef, useState, type FormEvent, type ReactNode } from 'react'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { saveDepartmentProperties, type DepartmentProperties, type DeptResp } from '@/lib/api/dept'
import { getSessionId } from '@/lib/auth-session'

export function DepartmentPropertyEditor({
  dept,
  session,
  onCancel,
  onSaved,
  platformEdit
}: {
  dept: DeptResp
  session: string | null
  onCancel: () => void
  platformEdit?: {
    fields: ReactNode
    ready: boolean
    save: (before: DepartmentProperties, after: DepartmentProperties, form: FormData) => Promise<void>
  }
  onSaved: () => void
}) {
  const [before] = useState<DepartmentProperties>(() => ({
    name: dept.name,
    sortOrder: dept.sort,
    remark: dept.description || '',
    status: dept.status === 1
  }))
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending.current) return
    const form = event.currentTarget
    const data = new FormData(form)
    pending.current = true
    setBusy(true)
    setError('')
    try {
      const after = {
        name: String(data.get('name')).trim(),
        sortOrder: Number(data.get('sort')),
        remark: String(data.get('remark')).trim(),
        status: platformEdit ? before.status : data.has('enabled')
      }
      if (platformEdit) await platformEdit.save(before, after, data)
      else await saveDepartmentProperties(dept.id, before, after, session)
      if (getSessionId() === session) {
        onSaved()
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '保存失败')
    } finally {
      pending.current = false
      setBusy(false)
    }
  }
  return (
    <form onSubmit={save} className="grid gap-3 p-4">
      <label>
        部门名称
        <Input name="name" defaultValue={before.name} required maxLength={128} autoFocus />
      </label>
      <label>
        排序
        <Input name="sort" type="number" defaultValue={before.sortOrder} required min={0} max={2147483647} />
      </label>
      <label>
        备注
        <Input name="remark" defaultValue={before.remark} maxLength={1000} />
      </label>
      {platformEdit ? (
        platformEdit.fields
      ) : (
        <label className="flex items-center gap-2">
          <input name="enabled" type="checkbox" defaultChecked={before.status} />
          启用部门
        </label>
      )}
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
      <div className="flex gap-2">
        <Button type="submit" disabled={busy || platformEdit?.ready === false}>
          保存属性
        </Button>
        <Button type="button" variant="outline" disabled={busy} onClick={onCancel}>
          取消
        </Button>
      </div>
    </form>
  )
}
