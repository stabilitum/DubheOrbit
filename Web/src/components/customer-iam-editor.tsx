import { LoadingState } from '@/components/loading-state'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { DeptTreeSelect } from '@/components/dept-tree-select'
import { EntityDrawer } from '@/components/entity-drawer'
import { FeatureAccessTree } from '@/components/feature-access-tree'
import { QueryState } from '@/components/query-state'
import { Button } from '@/components/ui/button'
import { UserRoleSelect } from '@/routes/(main)/(app)/system/user/-components/user-role-select'
import { Switch } from '@/components/ui/switch'
import { scopeLabels } from '@/components/user-editor-fields'
import { DrawerFooter } from '@/components/ui/drawer'
import { FilterSelect } from '@/components/filter-select'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { platformDepartmentQuery } from '@/lib/api/dept'
import {
  changeEntry,
  platformIamOptions,
  type Action,
  type Customer,
  type DirectoryKind,
  type Entry,
  roleForDepartment
} from '@/lib/api/platform-iam'

export type EditorState = { action: Action; row: Entry | null }

export function CustomerIamEditor({
  kind,
  customer,
  session,
  editor,
  close,
  saved
}: {
  kind: DirectoryKind
  customer: Customer
  session: string
  editor: EditorState
  close: () => void
  saved: () => void
}) {
  const { row, action } = editor
  const user = kind === 'users'
  const create = action === 'create'
  const properties = action === 'properties' || create
  const grants = action === 'features' || action === 'roles'
  const titles: Record<Action, string> = {
    create: user ? '新增用户' : '新增角色',
    properties: user ? '修改用户' : '修改角色',
    password: '重置密码',
    roles: '分配角色',
    features: '功能授权',
    status: row?.status ? '停用' : '启用',
    delete: '确认删除'
  }
  const roleProperties = !user && properties
  const [enabled, setEnabled] = useState(true)
  const [scope, setScope] = useState(row?.scope ?? 'DEPT')
  const [group, selectGroup] = useState(row?.groupId ?? '')
  const [selected, select] = useState<string[]>(row?.keys ?? [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const current = useRef<AbortController | null>(null)
  useEffect(() => {
    const c = new AbortController()
    current.current = c
    return () => c.abort()
  }, [])
  const departments = useQuery({
    ...platformDepartmentQuery(session, customer.code),
    enabled: create || roleProperties || action === 'roles'
  })
  const candidateQuery = useQuery({
    queryKey: ['platform-iam-options', session, customer.code, customer.sessionEpoch, action],
    enabled: grants || (create && user),
    staleTime: 0,
    queryFn: async ({ signal }) => {
      const items = await platformIamOptions(customer.code, user ? 'roles' : 'features', signal)
      return items
    }
  })
  const options = {
    ...candidateQuery,
    data: user
      ? candidateQuery.data?.filter(r => roleForDepartment(r, row?.groupId ?? group, departments.data))
      : candidateQuery.data
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const controller = current.current
    if (!controller || controller.signal.aborted || busy) return
    const form = event.currentTarget
    const data = new FormData(form)
    const value = (name: string) => String(data.get(name) ?? '').trim()
    const password = String(data.get('password') ?? '')
    let change: Record<string, unknown>
    if (properties) {
      change = user
        ? {
            type: create ? 'createUser' : 'userProperties',
            name: value('name'),
            email: value('email') || null,
            phone: value('phone') || null
          }
        : {
            type: create ? 'createRole' : 'roleProperties',
            name: value('name'),
            description: value('description'),
            groupId: group,
            scope
          }
      if (create) {
        Object.assign(change, { code: value('code'), groupId: group, enabled })
        if (user) Object.assign(change, { password, roleIds: selected })
      }
    } else if (grants) {
      change = { type: action, keys: selected }
    } else if (action === 'password') {
      change = { type: action, password }
    } else if (action === 'status') {
      change = { type: action, enabled: !row?.status }
    } else {
      change = { type: 'delete' }
    }
    setBusy(true)
    setError('')
    try {
      await changeEntry(customer, kind, row, action, change, value('reason'), session, controller.signal)
      if (!controller.signal.aborted) saved()
    } catch (cause) {
      if (!controller.signal.aborted) {
        setError(cause instanceof Error ? cause.message : '保存失败')
        const field = form.elements.namedItem('password')
        if (field instanceof HTMLInputElement) field.value = ''
      }
    } finally {
      if (!controller.signal.aborted) setBusy(false)
    }
  }
  const candidates = options.data ?? []
  return (
    <EntityDrawer
      title={titles[action]}
      description={[customer.name, row?.code].filter(Boolean).join(' · ')}
      open
      onClose={close}
      closeDisabled={busy}
    >
      <form onSubmit={submit} className="flex min-h-0 flex-1 flex-col">
        <div className="grid min-h-0 flex-1 content-start gap-4 overflow-y-auto p-4">
          {create && (
            <>
              <label>
                {user ? '用户名' : '角色编码'}
                <Input name="code" maxLength={128} required />
              </label>
            </>
          )}
          {(create || roleProperties) && (
            <>
              <label>
                所属部门
                <DeptTreeSelect
                  value={group}
                  onChange={id => {
                    selectGroup(id)
                    if (!user) return
                    const retained = selected.filter(key =>
                      candidateQuery.data?.some(
                        role => role.id === key && roleForDepartment(role, id, departments.data)
                      )
                    )
                    select(retained)
                    setError(retained.length < selected.length ? '已移除新部门不可分配的角色' : '')
                  }}
                  data={departments.data ?? []}
                  enabled={false}
                  loading={departments.isPending}
                />
              </label>
              {departments.isError && <QueryState state="error" onRetry={() => void departments.refetch()} />}
            </>
          )}
          {properties && (
            <label>
              {user ? '昵称' : '角色名称'}
              <Input name="name" defaultValue={row?.name} maxLength={user ? 64 : 128} required={!user} />
            </label>
          )}
          {properties &&
            (user ? (
              <>
                <label>
                  邮箱
                  <Input type="email" name="email" defaultValue={row?.email ?? ''} maxLength={255} />
                </label>
                <label>
                  手机号
                  <Input type="tel" name="phone" defaultValue={row?.phone ?? ''} maxLength={11} />
                </label>
              </>
            ) : (
              <label>
                描述
                <Textarea name="description" defaultValue={row?.description ?? ''} maxLength={1000} />
              </label>
            ))}
          {(action === 'password' || (create && user)) && (
            <label>
              {create ? '初始密码' : '新密码'}
              <Input type="password" autoComplete="new-password" name="password" minLength={8} required />
            </label>
          )}
          {roleProperties && (
            <FilterSelect
              label="权限层级"
              value={scope}
              onValueChange={value => setScope(value ?? 'DEPT')}
              options={[
                { value: 'TENANT', label: '当前租户' },
                { value: 'DEPT', label: '当前部门' },
                { value: 'DEPT_SUBTREE', label: '当前部门及其下' }
              ]}
            />
          )}
          {create && user && (
            <label>
              角色
              <UserRoleSelect
                choices={candidates.map(item => ({
                  label: [item.name, item.groupName, scopeLabels[item.scope ?? '']].filter(Boolean).join(' · '),
                  value: item.id
                }))}
                value={selected}
                onChange={select}
                disabled={!group || !options.isSuccess}
              />
            </label>
          )}
          {create && user && (
            <label className="flex items-center gap-2">
              <Switch checked={enabled} onCheckedChange={setEnabled} />
              启用账号
            </label>
          )}
          {create && user && options.isError && <QueryState state="error" onRetry={() => void options.refetch()} />}
          {grants &&
            (options.isError ? (
              <QueryState state="error" onRetry={() => void options.refetch()} />
            ) : options.isPending ? (
              <LoadingState label="正在读取可选项…" />
            ) : action === 'features' ? (
              <div className="h-80">
                <FeatureAccessTree
                  emptyText="当前套餐没有功能"
                  features={candidates.map(r => ({ key: r.id, name: r.name, module: r.description ?? '功能' }))}
                  selection={{
                    allowed: new Set(candidates.map(r => r.id)),
                    selected,
                    change: keys => select(keys.map(String).filter(k => candidates.some(r => r.id === k)))
                  }}
                />
              </div>
            ) : (
              <label>
                角色
                <UserRoleSelect
                  choices={candidates.map(item => ({
                    label: [item.name, item.groupName, scopeLabels[item.scope ?? '']].filter(Boolean).join(' · '),
                    value: item.id
                  }))}
                  value={selected}
                  onChange={select}
                />
              </label>
            ))}
          {grants && options.isSuccess && selected.some(k => !candidates.some(r => r.id === k)) && (
            <div>
              已有授权项已停用或移出套餐。
              <Button
                type="button"
                variant="link"
                onClick={() => select(selected.filter(k => candidates.some(r => r.id === k)))}
              >
                移除不可用项
              </Button>
            </div>
          )}
          <label>
            变更原因
            <Input name="reason" required maxLength={256} />
          </label>
          {error && <p role="alert">{error}</p>}
        </div>
        <DrawerFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={close}>
            取消
          </Button>
          <Button
            type="submit"
            disabled={
              busy ||
              ((create || roleProperties) && (!group || !departments.isSuccess)) ||
              (create && user && !options.isSuccess) ||
              (grants && (!options.isSuccess || selected.some(k => !candidates.some(r => r.id === k))))
            }
          >
            {action === 'delete' ? '确认删除' : '保存'}
          </Button>
        </DrawerFooter>
      </form>
    </EntityDrawer>
  )
}
