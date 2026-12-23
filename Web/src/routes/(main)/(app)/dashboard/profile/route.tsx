import { LoadingState } from '@/components/loading-state'
import { useRef, useState } from 'react'

import { useQuery } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { Camera } from 'lucide-react'

import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { Separator } from '@/components/ui/separator'
import { Spinner } from '@/components/ui/spinner'
import { TenantCodeRequests } from '@/components/tenant-code-requests'
import { IamPermissions } from '@/security/iam-permissions'
import { QueryState } from '@/components/query-state'
import { Tabs, TabsContent, TabsIndicator, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { getInitials } from '@/lib/utils'
import { getSessionId } from '@/lib/auth-session'
import { readSelfProfile, uploadSelfAvatar } from '@/lib/api/profile'
import { useAuthStore } from '@/stores/auth/auth-provider'

import { AvatarCrop } from './-components/avatar-crop'
import { ProfileEditor } from './-components/profile-editor'
import { BusinessConsents } from './-components/business-consents'
import { DeviceDiagnoses } from './-components/device-diagnoses'
import { EmergencyReviews } from './-components/emergency-reviews'
import { PasswordForm } from './-components/password-form'
import { ScreenLockForm } from './-components/screen-lock-form'

export const Route = createFileRoute('/(main)/(app)/dashboard/profile')({ component: Page })

function Page() {
  const user = useAuthStore(state => state.user)
  const loadUser = useAuthStore(state => state.loadUser)
  const profile = useQuery({
    queryKey: ['self-profile', user?.sessionId],
    queryFn: ({ signal }) => readSelfProfile(signal),
    enabled: Boolean(user),
    staleTime: 0
  })
  const account = profile.data
  if (!user) return null
  const canDiagnose = !user.bootstrapAdmin && !!user.permissions?.includes(IamPermissions.diagnosisRead)
  const canApprove = !user.bootstrapAdmin && !!user.permissions?.includes(IamPermissions.diagnosisApprove)
  const canApply =
    !user.bootstrapAdmin &&
    user.roles?.includes('admin') &&
    user.permissions?.includes(IamPermissions.tenantCodeRequest) &&
    user.tenantCode
  const fields = account
    ? [
        ['用户 ID', account.id],
        ['身份', user.bootstrapAdmin ? '平台账号' : '租户账号'],
        ['租户 ID', user.tenantCode],
        ...(account.currentPackageName ? [['本租户当前套餐', account.currentPackageName]] : []),
        ['所属部门', user.deptName],
        ['创建时间', account.createTime]
      ]
    : []

  return (
    <section className="flex min-w-0 flex-col gap-4 pb-4" data-content-padding="false">
      <h1 className="px-4 pt-5 font-heading text-xl leading-6 font-semibold tracking-tight sm:text-2xl">个人中心</h1>
      <Tabs
        key={user.sessionId}
        defaultValue={user.pwdExpired ? 'security' : 'personal'}
        className="min-h-0 flex-1 gap-0"
      >
        <div className="touch-pan-x scrollbar-none overflow-x-auto overscroll-x-contain border-y">
          <TabsList
            variant="line"
            className="w-max min-w-full justify-start gap-4 px-4 *:data-[slot=tabs-trigger]:flex-none *:data-[slot=tabs-trigger]:after:hidden"
          >
            <TabsTrigger value="personal">个人信息</TabsTrigger>
            <TabsTrigger value="security">账号安全</TabsTrigger>
            {!user.bootstrapAdmin && <TabsTrigger value="consents">业务代办授权</TabsTrigger>}
            <TabsTrigger value="received">收到的代办授权</TabsTrigger>
            {canApply && <TabsTrigger value="requests">租户改码</TabsTrigger>}
            {account?.emergencyReviewer && <TabsTrigger value="reviews">应急复核</TabsTrigger>}
            {!user.bootstrapAdmin && <TabsTrigger value="diagnosis">设备诊断工单</TabsTrigger>}
            <TabsIndicator />
          </TabsList>
        </div>
        <div className="min-w-0 px-4 md:px-6">
          {!user.bootstrapAdmin && (
            <TabsContent value="diagnosis">
              <DeviceDiagnoses
                key={user.sessionId}
                session={user.sessionId}
                canRead={canDiagnose}
                canApprove={canApprove}
              />
            </TabsContent>
          )}
          {account?.emergencyReviewer && (
            <TabsContent value="reviews">
              <EmergencyReviews key={user.sessionId} session={user.sessionId} />
            </TabsContent>
          )}
          <TabsContent value="personal" className="py-4">
            {profile.isError ? (
              <QueryState state="error" onRetry={() => void profile.refetch()} />
            ) : !account ? (
              <LoadingState label="正在读取个人资料…" />
            ) : (
              <div key={user.sessionId} className="flex min-w-0 flex-col gap-6">
                <SelfAvatar
                  value={account.avatar}
                  name={account.nickname || account.username}
                  email={account.email}
                  session={user.sessionId}
                  reload={() => Promise.all([profile.refetch({ throwOnError: true }), loadUser()])}
                />
                <ProfileEditor
                  profile={account}
                  session={user.sessionId}
                  reload={() => Promise.all([profile.refetch({ throwOnError: true }), loadUser()])}
                />
                <Separator />
                <div className="flex flex-col gap-2">
                  <h2 className="font-heading text-base font-medium">账号详情</h2>
                  <dl className="grid gap-x-8 gap-y-4 sm:grid-cols-2">
                    {fields.map(([label, value]) => (
                      <div key={label} className="flex min-w-0 flex-col gap-1">
                        <dt className="text-xs text-muted-foreground">{label}</dt>
                        <dd className="text-sm wrap-anywhere">{value || '—'}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
                <div className="flex flex-col gap-2">
                  <h2 className="font-heading text-base font-medium">角色信息</h2>
                  {account.roles.length ? (
                    <div className="flex flex-wrap gap-2">
                      {account.roles.map(role => (
                        <Badge key={role} variant="secondary" className="rounded-sm">
                          {role}
                        </Badge>
                      ))}
                    </div>
                  ) : (
                    <p className="text-sm text-muted-foreground">暂无角色</p>
                  )}
                </div>
              </div>
            )}
          </TabsContent>
          {!user.bootstrapAdmin && (
            <TabsContent value="consents">
              <BusinessConsents key={user.sessionId} session={user.sessionId} />
            </TabsContent>
          )}
          <TabsContent value="received">
            <BusinessConsents key={`received:${user.sessionId}`} session={user.sessionId} received />
          </TabsContent>
          {canApply && (
            <TabsContent value="requests">
              <TenantCodeRequests key={user.sessionId} session={user.sessionId} tenantCode={canApply} />
            </TabsContent>
          )}
          <TabsContent value="security" className="space-y-6 py-4">
            <div className="max-w-md">
              <h2 className="font-heading text-base font-medium">修改密码</h2>
              <p className="mt-1 mb-4 text-sm text-muted-foreground">
                当前密码和新密码会在本地加密后提交，修改成功后所有设备都会退出登录。
              </p>
              <PasswordForm key={user.sessionId} />
            </div>
            {!user.pwdExpired && (
              <>
                <Separator />
                <ScreenLockForm key={user.sessionId} session={user.sessionId} />
              </>
            )}
          </TabsContent>
        </div>
      </Tabs>
    </section>
  )
}

function SelfAvatar({
  value,
  name,
  email,
  session,
  reload
}: {
  value: string | null
  name: string
  email: string | null
  session: string
  reload: () => Promise<unknown>
}) {
  const [source, setSource] = useState<File | null>(null)
  const picker = useRef<HTMLInputElement>(null)
  const pending = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function upload(file: File) {
    if (pending.current || getSessionId() !== session) return
    pending.current = true
    setBusy(true)
    setError('')
    try {
      await uploadSelfAvatar(file, session)
      if (getSessionId() === session) await reload()
    } finally {
      pending.current = false
      if (getSessionId() === session) setBusy(false)
    }
  }
  return (
    <div>
      <div className="flex min-w-0 items-center gap-4">
        <Input
          ref={picker}
          type="file"
          aria-label="头像文件"
          className="hidden"
          disabled={busy}
          onChange={event => {
            const file = event.target.files?.[0]
            event.target.value = ''
            if (!file) return
            if (
              !['image/png', 'image/jpeg', 'image/webp'].includes(file.type) ||
              !file.size ||
              file.size > 20 * 1024 * 1024
            ) {
              setError('请选择不超过 20 MiB 的 PNG、JPEG 或 WebP 图片')
              return
            }
            setError('')
            setSource(file)
          }}
          accept="image/png,image/jpeg,image/webp"
        />
        <button
          type="button"
          aria-label="修改头像"
          className="group relative size-14 shrink-0 overflow-hidden rounded-full focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:opacity-70 sm:size-16"
          disabled={busy}
          onClick={() => picker.current?.click()}
        >
          <Avatar className="size-full">
            {value?.startsWith('/api/v1/user-center/avatar?v=') && <AvatarImage alt={name} src={value} />}
            <AvatarFallback className="text-lg font-medium sm:text-xl">{getInitials(name)}</AvatarFallback>
          </Avatar>
          <span className="absolute inset-0 flex flex-col items-center justify-center gap-1 bg-black/45 text-white opacity-0 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100">
            {busy ? <Spinner /> : <Camera className="size-4" />}
            <span className="text-[10px] leading-none">修改头像</span>
          </span>
        </button>
        <div className="flex min-w-0 flex-col gap-0.5">
          <p className="truncate font-heading text-xl leading-6 font-semibold tracking-tight sm:text-2xl sm:leading-7">
            {name}
          </p>
          {email && <p className="truncate text-sm leading-5 text-muted-foreground">{email}</p>}
        </div>
      </div>
      {source && <AvatarCrop source={source} close={() => setSource(null)} upload={upload} />}
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
    </div>
  )
}
