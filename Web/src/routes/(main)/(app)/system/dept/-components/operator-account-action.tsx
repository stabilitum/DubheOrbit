import { ChoiceField } from '@/components/choice-field'
import { useRef, useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { UserAccountFields } from '@/components/user-editor-fields'
import { operationAuthorization } from '@/components/platform-verification'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import type { DeptResp } from '@/lib/api/dept'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'

type Props = { department: DeptResp; session: string; code: string }
export function OperatorAccountAction(props: Props) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button variant="outline" onClick={() => setOpen(true)}>
        新增运营账号
      </Button>
      {open && <AccountDialog {...props} close={() => setOpen(false)} />}
    </>
  )
}
function AccountDialog({ department, session, code, close }: Props & { close: () => void }) {
  const verification = operationAuthorization(session)
  const client = useQueryClient()
  const lock = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [access, setAccess] = useState('read')
  const [createDevice, setCreateDevice] = useState(false)
  const combined = access === 'proposal-package'
  const proposeCode = combined || access === 'proposal'
  const changePackage = combined || access === 'package'
  const transfer = changePackage || proposeCode || access === 'transfer'
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (lock.current || !verification.ready) return
    const form = e.currentTarget
    const fields = new FormData(form)
    const dataScope = transfer ? 2 : Number(fields.get('scope'))
    const followup = transfer || access === 'followup'
    lock.current = true
    setBusy(true)
    setError('')
    try {
      const opToken = await verification.authorize(
        `${OpTokenScopes.platformOperatorCreatePrefix}${department.id}:${dataScope}${access === 'read' ? '' : `:${access}`}${createDevice ? ':device-create' : ''}`
      )
      await http.post(
        '/platform/operators',
        {
          departmentId: String(department.id),
          username: fields.get('username'),
          password: fields.get('password'),
          dataScope,
          followup,
          transfer,
          proposeCode,
          changePackage,
          createDevice,
          reason: fields.get('reason'),
          opToken
        },
        { silent: true, skipAuthRefresh: true }
      )
      if (getSessionId() !== session) return
      void client.invalidateQueries({ queryKey: ['department-members', session, code, department.id] })
      void client.invalidateQueries({ queryKey: ['platform', session, 'department-tree', code] })
      close()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '未能创建运营账号')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !lock.current) close()
      }}
    >
      <DialogContent className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>新增运营账号</DialogTitle>
        </DialogHeader>
        <form onSubmit={submit}>
          <fieldset disabled={busy} className="grid gap-3">
            <p>所属部门：{department.name}。运营权限仅对分配范围内的客户生效。</p>
            <UserAccountFields />
            <label>
              运营权限
              <ChoiceField
                name="access"
                aria-label="运营权限"
                value={access}
                onValueChange={value => setAccess(value)}
                options={[
                  { value: 'read', label: '只读名册' },
                  { value: 'followup', label: '名册与客户跟进' },
                  { value: 'transfer', label: '主管：客户跟进与转交' },
                  { value: 'package', label: '主管：客户跟进、转交及切换套餐' },
                  { value: 'proposal', label: '主管：客户跟进、转交及改码申请' },
                  { value: 'proposal-package', label: '主管：客户跟进、转交、改码申请及切换套餐' }
                ]}
              />
            </label>
            <label>
              客户名册范围
              <ChoiceField
                name="scope"
                key={access}
                defaultValue={transfer ? '2' : '4'}
                disabled={transfer}
                aria-label="客户名册范围"
                options={[
                  { value: '4', label: '仅本人负责的客户' },
                  { value: '2', label: '本部门及以下部门负责的客户' }
                ]}
              />
            </label>
            <label className="flex items-center gap-2">
              <Checkbox checked={createDevice} onCheckedChange={setCreateDevice} />
              允许为管理辖区内的客户代建设备
            </label>
            <label>
              开通原因
              <Input name="reason" required maxLength={256} />
            </label>

            {error && <p role="alert">{error}</p>}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={close}>
                取消
              </Button>
              <Button type="submit" disabled={!verification.ready}>
                创建账号
              </Button>
            </div>
          </fieldset>
        </form>
      </DialogContent>
    </Dialog>
  )
}
