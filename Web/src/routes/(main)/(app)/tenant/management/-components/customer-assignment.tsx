import { LoadingState } from '@/components/loading-state'
import { ChoiceField } from '@/components/choice-field'
import { useState, useRef, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { QueryState } from '@/components/query-state'
import { operationAuthorization } from '@/components/platform-verification'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { DeptTreeSelect } from '@/components/dept-tree-select'
import { platformDepartmentQuery, type DeptMember } from '@/lib/api/dept'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { DETAIL_STALE_TIME_MS } from '@/lib/query-client'
import { DeptMembers } from '@/routes/(main)/(app)/system/dept/-components/dept-members'
import { OpTokenScopes } from '@/security/op-token-scopes'
import type { TenantDirectoryEntry } from './tenant-detail-drawer'

type Assignment = {
  revision: string
  jurisdiction: { version: string; members: { id: string; name: string; duty: string }[] }
  operatorCode: string
  departmentId: string | null
  departmentName: string | null
  employeeName: string | null
}
const endpoint = (code: string) => `/platform/tenants/${encodeURIComponent(code)}/assignment`

export function CustomerAssignment({ tenant }: { tenant: TenantDirectoryEntry }) {
  const session = getSessionId()
  const [editing, edit] = useState<Assignment | null>(null)
  const [message, setMessage] = useState('')
  const query = useQuery({
    queryKey: ['platform', session, 'customer-assignment', tenant.code],
    queryFn: ({ signal }) => http.get<Assignment>(endpoint(tenant.code), { signal }),
    enabled: !!session,
    staleTime: DETAIL_STALE_TIME_MS,
    refetchOnMount: 'always'
  })
  const data = query.isFetchedAfterMount && !query.isFetching ? query.data : undefined
  return (
    <section className="mt-5 grid gap-2" aria-label="客户运营归属">
      <h3 className="font-medium">客户运营归属</h3>
      {query.isError ? (
        <QueryState state="error" onRetry={() => void query.refetch()} />
      ) : data ? (
        <>
          <p>
            {data.departmentName ?? '尚未分配'}
            {data.employeeName && ` · ${data.employeeName}`}
          </p>
          <p>
            管理辖区：
            {data.jurisdiction.members
              .filter(m => m.duty === 'manage')
              .map(m => m.name)
              .join('、') || '无'}
          </p>
          <p>
            审计辖区：
            {data.jurisdiction.members
              .filter(m => m.duty === 'audit')
              .map(m => m.name)
              .join('、') || '无'}
          </p>
          {!editing && (
            <Button
              variant="outline"
              onClick={() => {
                edit(data)
                setMessage('')
              }}
            >
              调整运营归属或辖区
            </Button>
          )}
        </>
      ) : (
        <LoadingState label="正在读取客户运营归属…" />
      )}
      {editing && session && (
        <AssignmentEditor
          tenant={tenant}
          current={editing}
          session={session}
          close={saved => {
            edit(null)
            if (saved) setMessage('变更已保存')
            void query.refetch()
          }}
        />
      )}
      {message && <p role="status">{message}</p>}
    </section>
  )
}

function AssignmentEditor({
  tenant,
  current,
  session,
  close
}: {
  tenant: TenantDirectoryEntry
  current: Assignment
  session: string
  close: (saved: boolean) => void
}) {
  const [department, setDepartment] = useState('')
  const [employee, setEmployee] = useState<DeptMember | null>(null)
  const [action, setAction] = useState('assign')
  const withdraw = action === 'withdraw'
  const jurisdiction = ['manage', 'audit', 'revoke'].includes(action)
  const [revokedMember, setRevokedMember] = useState('')
  const previous = current.jurisdiction.members.find(member => member.id === revokedMember)
  const ready = jurisdiction ? (action === 'revoke' ? !!previous : !!employee) : withdraw || !!department
  const revision = jurisdiction ? current.jurisdiction.version : current.revision
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  const verification = operationAuthorization(session)
  const tree = useQuery(platformDepartmentQuery(session, current.operatorCode))
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (pending.current || !verification.ready || !ready) return
    const form = e.currentTarget
    const values = new FormData(form)
    pending.current = true
    setBusy(true)
    setError('')
    try {
      const opToken = await verification.authorize(
        `${OpTokenScopes.platformCustomerAssignPrefix}${tenant.code.toLowerCase()}:${revision}`
      )
      await http.post(
        endpoint(tenant.code),
        {
          revision,
          sessionEpoch: tenant.sessionEpoch,
          reason: values.get('reason'),
          opToken,
          target: jurisdiction
            ? {
                kind: 'jurisdiction',
                employeeId: action === 'revoke' ? previous?.id : employee?.id,
                duty: action === 'revoke' ? previous?.duty : action,
                enabled: action !== 'revoke'
              }
            : withdraw
              ? { kind: 'withdraw' }
              : employee
                ? { kind: 'employee', departmentId: department, employeeId: employee.id }
                : { kind: 'department', departmentId: department }
        },
        { silent: true }
      )
      if (getSessionId() === session) close(true)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '未能更改运营归属')
    } finally {
      pending.current = false
      setBusy(false)
    }
  }
  return (
    <fieldset disabled={busy} className="grid gap-3">
      <p className="text-muted-foreground">分配客户仅指定运营负责人，不授予客户内部访问权。</p>
      <label>
        操作
        <ChoiceField
          aria-label="操作"
          value={action}
          onValueChange={setAction}
          options={[
            { value: 'assign', label: '分配到部门或员工' },
            { value: 'manage', label: '授予管理辖区' },
            { value: 'audit', label: '授予审计辖区' },
            { value: 'revoke', label: '撤销辖区', disabled: !current.jurisdiction.members.length },
            { value: 'withdraw', label: '撤回当前分配', disabled: !current.departmentId }
          ]}
        />
      </label>
      {action === 'revoke' && (
        <ChoiceField
          aria-label="撤销哪个账号的辖区"
          value={revokedMember}
          onValueChange={setRevokedMember}
          options={[
            { value: '', label: '选择账号' },
            ...current.jurisdiction.members.map(member => ({ value: member.id, label: member.name }))
          ]}
        />
      )}
      {!withdraw && action !== 'revoke' && (
        <>
          <DeptTreeSelect
            data={tree.data ?? []}
            loading={tree.isPending}
            disabled={tree.isError || busy}
            placeholder="选择运营部门"
            value={department}
            onChange={next => {
              setDepartment(next)
              setEmployee(null)
            }}
          />
          {tree.isError && <QueryState state="error" onRetry={() => void tree.refetch()} />}
          {department && (
            <>
              <p>负责人：{employee?.username ?? '仅分配到部门'}</p>
              {employee && (
                <Button type="button" variant="outline" onClick={() => setEmployee(null)}>
                  移除所选负责人
                </Button>
              )}
              <DeptMembers
                key={department}
                id={department}
                platformTenant={current.operatorCode}
                onPick={setEmployee}
              />
            </>
          )}
        </>
      )}
      <form className="grid gap-3" onSubmit={submit}>
        <label>
          变更原因
          <Input name="reason" maxLength={256} required />
        </label>

        {error && <p role="alert">{error}</p>}
        <div className="flex gap-2">
          <Button type="button" variant="outline" onClick={() => close(false)}>
            取消
          </Button>
          <Button type="submit" disabled={!verification.ready || !ready}>
            确认变更
          </Button>
        </div>
      </form>
    </fieldset>
  )
}
