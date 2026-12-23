import { useRef, useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'

import { operationAuthorization } from '@/components/platform-verification'
import { PlatformPackagePicker } from '@/components/platform-package-picker'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetDescription } from '@/components/ui/sheet'
import { http } from '@/lib/http'
import { setSession } from '@/lib/auth-session'
import { HOME_PATH } from '@/navigation/route-titles'
import { OpTokenScopes } from '@/security/op-token-scopes'

export type TenantStatusTarget = {
  code: string
  name: string
  enabled: boolean
  epoch: string
  session: string
  action: 'status' | 'package' | 'visit' | 'shadow' | 'code' | 'name'
  packageId: string
}

export function TenantStatusSheet({ tenant, close }: { tenant: TenantStatusTarget; close: () => void }) {
  const [open, setOpen] = useState(true)
  const naming = tenant.action === 'name'
  const renaming = tenant.action === 'code'
  const changingPackage = tenant.action === 'package'
  const visiting = tenant.action === 'visit'
  const shadow = tenant.action === 'shadow'
  const [packageId, setPackageId] = useState('')
  const title = shadow
    ? '影子登录'
    : naming
      ? '修改公司名称'
      : renaming
        ? '变更租户代码'
        : visiting
          ? '平台应急访问'
          : changingPackage
            ? '变更套餐'
            : tenant.enabled
              ? '停用租户'
              : '启用租户'
  const verification = operationAuthorization(tenant.session)
  const client = useQueryClient()
  const pending = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending.current || !verification.ready || (changingPackage && !packageId)) return
    const form = event.currentTarget
    const fields = new FormData(form)
    const oldCode = String(fields.get('oldCode') ?? '')
    const newCode = String(fields.get('newCode') ?? '')
    const newName = String(fields.get('newName') ?? '').trim()
    const username = String(fields.get('username') ?? '').trim()
    const reason = String(fields.get('reason') ?? '').trim()
    if (!reason || (shadow && !username)) {
      setError(shadow ? '请填写目标用户名和访问原因' : '请填写操作原因')
      return
    }
    if (naming && (!newName || newName === tenant.name)) {
      setError('请填写不同的新公司名称')
      return
    }
    if (renaming && (oldCode !== tenant.code || newCode === oldCode)) {
      setError('请准确输入原租户代码，并填写不同的新代码')
      return
    }
    pending.current = true
    setBusy(true)
    setError('')
    try {
      const opToken = await verification.authorize(
        shadow
          ? `${OpTokenScopes.platformShadowPrefix}${tenant.code.toLowerCase()}`
          : naming
            ? `${OpTokenScopes.platformTenantNamePrefix}${tenant.code.toLowerCase()}`
            : renaming
              ? `${OpTokenScopes.platformTenantRenamePrefix}${oldCode}:${newCode}`
              : visiting
                ? `${OpTokenScopes.platformTenantVisitPrefix}${tenant.code.toLowerCase()}`
                : changingPackage
                  ? OpTokenScopes.platformTenantPackage
                  : OpTokenScopes.platformTenantStatus
      )
      const result = await http.post<{ sessionId?: string }>(
        `/platform/tenants/${tenant.code}/${tenant.action}`,
        {
          ...(shadow
            ? { username }
            : naming
              ? { oldName: tenant.name, newName }
              : renaming
                ? { oldCode, newCode }
                : changingPackage
                  ? { packageId }
                  : visiting
                    ? {}
                    : { enabled: !tenant.enabled }),
          sessionEpoch: tenant.epoch,
          reason,
          opToken
        },
        { silent: true }
      )
      if (shadow) {
        if (!result?.sessionId?.startsWith('shadow-')) throw new Error('影子会话响应无效')
        setSession(result.sessionId)
        window.location.replace(HOME_PATH)
        return
      }
      void client.invalidateQueries({ queryKey: ['dashboard-overview', tenant.session] })
      setOpen(false)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '操作失败')
    } finally {
      void client.invalidateQueries({ queryKey: ['platform', tenant.session] })
      pending.current = false
      setBusy(false)
    }
  }
  return (
    <Sheet
      open={open}
      onOpenChange={next => {
        if (!pending.current) setOpen(next)
      }}
      onOpenChangeComplete={shown => {
        if (!shown) close()
      }}
    >
      <SheetContent className="gap-0 overflow-y-auto sm:max-w-md">
        <SheetHeader className="border-b pr-12">
          <SheetTitle>{title}</SheetTitle>
          <SheetDescription>
            {tenant.name}：
            {shadow
              ? '以指定用户身份访问此租户。页面访问及资产操作将记入审计日志。'
              : naming
                ? '仅更新公司显示名称，登录代码和现有会话不变。'
                : renaming
                  ? '旧代码将停用，已登录的用户需要重新登录。历史代码不能重新分配。'
                  : visiting
                    ? '应急访问绑定当前平台登录，最长 15 分钟，可提前退出。访问原因由独立安全复核人查看。'
                    : changingPackage
                      ? '更换后用户需重新登录。套餐仅限制可用功能，不额外授予角色权限。'
                      : tenant.enabled
                        ? '该租户将不能登录，现有登录会话失效。'
                        : '用户可重新登录。停用前的登录会话不会恢复。'}
          </SheetDescription>
        </SheetHeader>
        <form className="p-5" onSubmit={submit}>
          <fieldset disabled={busy} className="grid gap-4">
            {shadow && (
              <label>
                目标用户名
                <Input name="username" required maxLength={64} autoComplete="off" />
              </label>
            )}
            {naming && (
              <label>
                新公司名称
                <Input name="newName" defaultValue={tenant.name} required maxLength={128} />
              </label>
            )}
            {renaming && (
              <>
                <label>
                  输入原代码 {tenant.code} 以确认
                  <Input name="oldCode" maxLength={48} required autoComplete="off" />
                </label>
                <label>
                  新租户代码
                  <Input
                    name="newCode"
                    pattern="[A-Za-z][A-Za-z0-9_\-]{0,47}"
                    maxLength={48}
                    required
                    autoComplete="off"
                  />
                </label>
              </>
            )}
            {changingPackage && (
              <PlatformPackagePicker
                session={tenant.session}
                packageId={packageId}
                setPackageId={setPackageId}
                exclude={tenant.packageId}
              />
            )}
            <label>
              {visiting ? '授权原因' : shadow ? '访问原因' : '变更原因'}
              <Input name="reason" maxLength={256} required />
            </label>

            {error && <p role="alert">{error}</p>}
            <Button type="submit" disabled={!verification.ready || (changingPackage && !packageId)}>
              {title}
            </Button>
          </fieldset>
        </form>
      </SheetContent>
    </Sheet>
  )
}
