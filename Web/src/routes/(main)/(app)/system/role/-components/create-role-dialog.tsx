import { TreeSelect } from '@/components/ui/tree-select'
import { DrawerFooter } from '@/components/ui/drawer'
import { departmentNodes, scopeLabels } from '@/components/user-editor-fields'
import { useRef, useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'

import { FilterSelect } from '@/components/filter-select'
import { Button } from '@/components/ui/button'
import { EntityDrawer, useDrawerExit } from '@/components/entity-drawer'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'

type RoleTarget = { parentId?: string | null; id: string; name: string; canGrantSubtree: boolean; canGrantAll: boolean }

export function CreateRoleDialog({ close }: { close: () => void }) {
  const { exitRef, afterExit } = useDrawerExit()
  const [session] = useState(getSessionId)
  const [scope, setScope] = useState('DEPT')
  const [target, select] = useState<RoleTarget>()
  const groupId = target?.id ?? ''
  const [error, setError] = useState('')
  const [auditor, setAuditor] = useState(false)
  const [busy, setBusy] = useState(false)
  const lock = useRef(false)
  const client = useQueryClient()
  const targets = useRoleTargets(session, true)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (lock.current || !groupId) return
    const fields = new FormData(event.currentTarget)
    const value = (key: string) => String(fields.get(key) ?? '').trim()
    lock.current = true
    setBusy(true)
    setError('')
    try {
      const opToken = await silentOperationToken(OpTokenScopes.usageRoleWrite, session)
      if (getSessionId() !== session) throw new Error('登录身份已变更')
      await http.post('/usage/role-creation', {
        groupId,
        scope: auditor ? 'TENANT' : scope,
        auditor,
        name: auditor ? '租户审计' : value('name'),
        code: value('code'),
        description: value('description'),
        enabled: fields.has('enabled'),
        opToken
      })
      if (getSessionId() !== session) return
      await client.invalidateQueries({ queryKey: ['tenant-roles', session] })
      afterExit(close)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '创建角色失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return (
    <EntityDrawer
      exitRef={exitRef}
      open
      title="新增角色"
      width={36}
      onClose={close}
      closeDisabled={busy}
      canClose={() => !lock.current}
    >
      <form className="flex min-h-0 flex-1 flex-col" onSubmit={submit}>
        <fieldset className="grid min-h-0 flex-1 content-start gap-4 overflow-y-auto p-4" disabled={busy}>
          {targets.data?.canEnableAuditor && (
            <FilterSelect
              label="角色类型"
              value={auditor ? 'auditor' : 'custom'}
              options={[
                { value: 'custom', label: '自定义角色' },
                { value: 'auditor', label: '启用内置租户审计角色' }
              ]}
              onValueChange={value => setAuditor(value === 'auditor')}
            />
          )}
          {!auditor && (
            <>
              <label>
                角色名称
                <Input name="name" required maxLength={128} />
              </label>
              <label>
                角色编码
                <Input name="code" placeholder="留空则自动生成" maxLength={128} />
              </label>
            </>
          )}
          <label>
            所属部门
            <TreeSelect
              data={departmentNodes(targets.data?.list ?? [])}
              value={groupId}
              showPathInTrigger
              loading={targets.isPending}
              placeholder="请选择所属部门"
              searchPlaceholder="查找部门"
              onChange={id => {
                select(targets.data?.list.find(t => t.id === id))
                setScope('DEPT')
              }}
            />
          </label>
          {!auditor && (
            <FilterSelect
              label="权限层级"
              value={scope}
              onValueChange={value => setScope(value ?? 'DEPT')}
              options={[
                'DEPT',
                ...(target?.canGrantSubtree ? ['DEPT_SUBTREE'] : []),
                ...(target?.canGrantAll ? ['TENANT'] : [])
              ].map(value => ({ value, label: scopeLabels[value] }))}
            />
          )}
          {targets.isError && (
            <Button type="button" onClick={() => void targets.refetch()}>
              重试加载部门
            </Button>
          )}
          {targets.isSuccess && !targets.data.list.length && <p>没有符合条件的可用部门</p>}
          {!auditor && (
            <>
              <label>
                备注
                <Textarea name="description" maxLength={1000} />
              </label>
              <label>
                <input type="checkbox" name="enabled" defaultChecked /> 启用角色
              </label>
            </>
          )}
          {error && <p role="alert">{error}</p>}
        </fieldset>
        <DrawerFooter>
          <Button type="button" variant="outline" onClick={() => afterExit(close)}>
            取消
          </Button>
          <Button type="submit" disabled={!groupId || busy}>
            创建
          </Button>
        </DrawerFooter>
      </form>
    </EntityDrawer>
  )
}

export function useRoleTargets(session: string | null, enabled: boolean) {
  return useQuery({
    enabled,
    queryKey: ['tenant-role-targets', session],
    queryFn: async ({ signal }) => {
      const list: RoleTarget[] = []
      for (let page = 1; ; page++) {
        const batch = await http.get<{ list: RoleTarget[]; more: boolean; canEnableAuditor: boolean }>(
          '/usage/role-creation',
          { signal, query: { page } }
        )
        list.push(...batch.list)
        if (!batch.more || !batch.list.length) return { list, canEnableAuditor: batch.canEnableAuditor }
      }
    }
  })
}
