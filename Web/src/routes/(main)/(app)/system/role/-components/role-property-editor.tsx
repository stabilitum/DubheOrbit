import { useRoleTargets } from './create-role-dialog'
import { TreeSelect } from '@/components/ui/tree-select'
import { departmentNodes, scopeLabels } from '@/components/user-editor-fields'
import { FilterSelect } from '@/components/filter-select'
import { useRef, useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'

type Properties = { groupId: string; scope: string; name: string; description: string }

export function RolePropertyEditor({
  id,
  groupId,
  scope,
  name,
  description,
  session,
  initiallyOpen = false
}: Properties & { id: string; session: string | null; initiallyOpen?: boolean }) {
  const cache = useQueryClient()
  const lock = useRef(false)
  const [before, setBefore] = useState<Properties | null>(initiallyOpen ? { groupId, scope, name, description } : null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [department, select] = useState(groupId)
  const [level, setLevel] = useState(scope)
  const targets = useRoleTargets(session, !!before)
  const target = targets.data?.list.find(t => t.id === department)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!before || lock.current) return
    const data = new FormData(event.currentTarget)
    const after = {
      groupId: department,
      scope: level,
      name: String(data.get('name') ?? '').trim(),
      description: String(data.get('description') ?? '').trim()
    }
    if (!after.name) {
      setError('请输入角色名称')
      return
    }
    lock.current = true
    setBusy(true)
    setError('')
    try {
      const opToken = await silentOperationToken(OpTokenScopes.usageRoleWrite, session)
      if (session !== getSessionId()) throw new Error('登录身份已变更')
      await http.patch(`/usage/roles/${encodeURIComponent(id)}/properties`, { before, after, opToken })
      if (session !== getSessionId()) return
      setBefore(null)
      await Promise.all([
        cache.invalidateQueries({ queryKey: ['tenant-roles', session] }),
        cache.invalidateQueries({ queryKey: ['tenant-role-detail', session, id] })
      ])
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '角色属性保存失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return before ? (
    <form aria-label="编辑角色属性" onSubmit={submit}>
      <fieldset disabled={busy} className="grid gap-3">
        <label>
          角色名称
          <Input required name="name" maxLength={128} defaultValue={before.name} />
        </label>
        <label>
          备注
          <Textarea name="description" maxLength={1000} defaultValue={before.description} />
        </label>
        <label>
          所属部门
          <TreeSelect
            data={departmentNodes(targets.data?.list ?? [])}
            value={department}
            showPathInTrigger
            searchPlaceholder="查找部门"
            onChange={id => {
              if (id) {
                select(String(id))
                setLevel('DEPT')
              }
            }}
          />
        </label>
        <FilterSelect
          label="权限层级"
          value={level}
          onValueChange={value => setLevel(value ?? 'DEPT')}
          options={[
            'DEPT',
            ...(target?.canGrantSubtree ? ['DEPT_SUBTREE'] : []),
            ...(target?.canGrantAll ? ['TENANT'] : [])
          ].map(value => ({ value, label: scopeLabels[value] }))}
        />
        {error && <p role="alert">{error}</p>}
        <div className="flex justify-end gap-2">
          <Button variant="outline" type="button" onClick={() => setBefore(null)}>
            取消
          </Button>
          <Button type="submit">保存</Button>
        </div>
      </fieldset>
    </form>
  ) : (
    <Button
      variant="outline"
      onClick={() => {
        select(groupId)
        setLevel(scope)
        setBefore({ groupId, scope, name, description })
        setError('')
      }}
    >
      编辑角色属性
    </Button>
  )
}
