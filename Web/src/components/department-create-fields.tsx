import { Input } from '@/components/ui/input'

export function readDepartmentFields(form: FormData) {
  return {
    name: String(form.get('name')).trim(),
    code: String(form.get('code')).trim(),
    remark: String(form.get('remark')).trim(),
    sortOrder: Number(form.get('sort')),
    status: form.get('enabled') === 'on'
  }
}

export function DepartmentCreateFields() {
  return (
    <>
      <label>
        部门名称
        <Input name="name" required maxLength={128} autoFocus />
      </label>
      <label>
        部门编码
        <Input
          name="code"
          required
          maxLength={128}
          pattern="[A-Za-z0-9_\-]+"
          title="可使用字母、数字、下划线和连字符"
        />
      </label>
      <label>
        排序
        <Input name="sort" type="number" required min={0} max={2147483647} defaultValue={0} />
      </label>
      <label>
        备注
        <Input name="remark" maxLength={1000} />
      </label>
      <label className="flex items-center gap-2">
        <input name="enabled" type="checkbox" defaultChecked />
        启用部门
      </label>
    </>
  )
}
