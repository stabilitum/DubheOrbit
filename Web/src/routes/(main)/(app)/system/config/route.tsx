import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { Activity, Clock, Database, Globe, HardDrive, LayoutDashboard, ShieldCheck } from 'lucide-react'
import { z } from 'zod'

import { useAuthStore } from '@/stores/auth/auth-provider'
import { Tabs, TabsContent, TabsIndicator, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { ConfigPanelHeader } from './-components/config-panel-header'
import { ConfigPanelError, ConfigPanelSkeleton } from './-components/config-panel-states'
import { ConfigSecurity } from './-components/config-security'
import { ConfigSite } from './-components/config-site'
import { ConfigLogin } from './-components/config-login'
import { ConfigMail } from './-components/config-mail'
import { ConfigSms } from './-components/sms/config-sms'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import {
  getDrivers,
  importDriver,
  policyFields,
  policyTabs,
  policyTitles,
  readPolicy,
  publishSnmpPolicy,
  savePolicy,
  testSnmpRunner,
  type PolicyTab,
  type PolicyValues
} from '@/lib/api/platform-policies'
import { siteOptionKeys } from '@/lib/query-keys'
import { getSessionId } from '@/lib/auth-session'

import { ConfigStorage } from './-components/storage/config-storage'

import { TenantPlatformDefaults } from './-components/tenant-platform-defaults'
import { TenantSelfGrantPolicy } from './-components/tenant-self-grant-policy'
import { IamPermissions } from '@/security/iam-permissions'
import { usePermission } from '@/hooks/use-permission'
import { OidLibraries } from './-components/oid-libraries'

const platformTabs = [
  'site',
  'security',
  'login',
  ...policyTabs.filter(tab => tab !== 'brand'),
  'storage',
  'mail',
  'sms'
] as const
const tenantTabs = ['device-defaults', 'self-grant-policy'] as const
const settingsTabs = [...platformTabs, ...tenantTabs] as const

export const Route = createFileRoute('/(main)/(app)/system/config')({
  validateSearch: z.object({
    tab: z.preprocess(tab => (tab === 'brand' ? 'security' : tab), z.enum(settingsTabs).catch('site'))
  }),
  component: Settings
})

function Settings() {
  const { tab: requested } = Route.useSearch()
  const navigate = useNavigate({ from: Route.fullPath })
  const session = getSessionId()
  const user = useAuthStore(s => s.user)
  const { hasAnyPermission, hasPermission } = usePermission()
  const tenant = !!user?.tenantCode && !user.bootstrapAdmin
  const catalog = hasAnyPermission([
    IamPermissions.assetsDeviceView,
    IamPermissions.assetsDeviceCreate,
    IamPermissions.assetsDeviceManage
  ])
  const visible = tenant
    ? tenantTabs.filter(key =>
        key === 'device-defaults' ? catalog : hasPermission(IamPermissions.assetsSelfGrantsConfigure)
      )
    : platformTabs
  const allowed = tenant ? visible.length > 0 : user?.bootstrapAdmin === true
  const tab = visible.find(key => key === requested) ?? visible[0]
  const tabStrip = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const strip = tabStrip.current
    const active = strip?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]')
    if (!strip || !active) return
    const container = strip.getBoundingClientRect()
    const selected = active.getBoundingClientRect()
    if (selected.left < container.left) strip.scrollLeft += selected.left - container.left
    else if (selected.right > container.right) strip.scrollLeft += selected.right - container.right
  }, [tab, allowed])
  if (!allowed) {
    return (
      <div className="flex h-64 items-center justify-center text-sm text-muted-foreground">暂无系统配置访问权限</div>
    )
  }
  return (
    <div className="flex w-full min-w-0 flex-col gap-4 pb-4" data-content-padding="false">
      <div className="px-4 pt-4 md:px-6">
        <h1 className="text-xl font-semibold tracking-tight">系统设置</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          {tenant ? '以下设置仅对当前租户生效。' : '以下策略由平台统一维护，对所有租户生效。'}
        </p>
      </div>
      <Tabs
        value={tab}
        onValueChange={value => {
          const next = z.enum(settingsTabs).safeParse(value)
          if (next.success) void navigate({ search: { tab: next.data } })
        }}
        className="min-h-0 min-w-0 flex-1 gap-0"
      >
        <div ref={tabStrip} className="w-full min-w-0 touch-pan-x overflow-x-auto overscroll-x-contain border-y">
          <TabsList
            aria-label="系统设置分类"
            className="w-max min-w-full justify-start gap-4 px-4 *:data-[slot=tabs-trigger]:flex-none"
            variant="line"
          >
            {visible.map(key => {
              const Icon = policyIcons[key]
              return (
                <TabsTrigger key={key} value={key} className="gap-2 after:hidden">
                  <Icon className="size-4" />
                  {tabTitles[key]}
                </TabsTrigger>
              )
            })}
            <TabsIndicator />
          </TabsList>
        </div>
        <div className="px-4 md:px-6">
          {visible.map(key => (
            <TabsContent key={key} value={key} className="py-4">
              {key === tab &&
                (key === 'self-grant-policy' ? (
                  <TenantSelfGrantPolicy key={session} session={session} />
                ) : key === 'device-defaults' ? (
                  <TenantPlatformDefaults
                    key={session}
                    session={session}
                    writable={hasPermission(IamPermissions.assetsDeviceManage)}
                  />
                ) : key === 'security' ? (
                  <div key={session} className="flex flex-col gap-8">
                    <ConfigSecurity session={session} />
                    <PolicyPanel session={session} tab="brand" />
                  </div>
                ) : key === 'site' ? (
                  <ConfigSite key={session} />
                ) : key === 'login' ? (
                  <ConfigLogin key={session} session={session} />
                ) : key === 'mail' ? (
                  <ConfigMail />
                ) : key === 'sms' ? (
                  <ConfigSms />
                ) : key === 'storage' ? (
                  <ConfigStorage key={session} session={session} />
                ) : (
                  <PolicyPanel key={`${session}:${key}`} session={session} tab={key} />
                ))}
            </TabsContent>
          ))}
        </div>
      </Tabs>
    </div>
  )
}

const tabTitles = {
  ...policyTitles,
  'device-defaults': '设备默认选型',
  'self-grant-policy': '资产授权',
  storage: '存储策略',
  mail: '邮件配置',
  sms: '短信配置',
  security: '安全配置',
  login: '登录配置',
  site: '网站配置'
} satisfies Record<(typeof settingsTabs)[number], string>

const policyIcons = {
  'device-defaults': LayoutDashboard,
  'self-grant-policy': ShieldCheck,
  snmp: Activity,
  'connection-target-policy': Globe,
  'panel-access-whitelist': ShieldCheck,
  'device-probe-policy': Activity,
  'database-connections': Database,
  session: Clock,
  storage: HardDrive,
  site: Globe,
  security: ShieldCheck,
  login: ShieldCheck,
  mail: Globe,
  sms: Globe,
  layout: LayoutDashboard
} satisfies Record<(typeof settingsTabs)[number], typeof Globe>

const show = (value: PolicyValues[string]) =>
  Array.isArray(value) ? value.join('\n') : typeof value === 'boolean' ? (value ? '启用' : '停用') : String(value)

function PolicyPanel({ tab, session }: { tab: PolicyTab; session: string | null }) {
  const [draft, setDraft] = useState<PolicyValues | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const lock = useRef(false)
  const client = useQueryClient()
  const key = ['platform-policy', session, tab]
  const query = useQuery({ queryKey: key, enabled: !!session, queryFn: ({ signal }) => readPolicy(tab, signal) })
  const values = draft ?? query.data
  const disabled = !draft || busy
  function updateField(name: string, value: string | boolean) {
    setDraft(current => (current ? { ...current, [name]: value } : null))
  }
  function edit() {
    if (!query.data) return
    setDraft({ ...query.data })
    setError('')
  }
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!draft || lock.current) return
    const form = new FormData(event.currentTarget)
    lock.current = true
    setBusy(true)
    setError('')
    try {
      await savePolicy(tab, form, session)
      if (session !== getSessionId()) return
      await Promise.all([
        client.invalidateQueries({ queryKey: key }),
        (tab === 'layout' || tab === 'brand') && client.invalidateQueries({ queryKey: siteOptionKeys.all })
      ])
      setDraft(null)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '保存失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  const title = tab === 'brand' ? '水印配置' : policyTitles[tab]
  return (
    <section aria-label={title} className="space-y-6">
      {values ? (
        <form aria-label={`编辑${title}`} onSubmit={save} className="flex flex-col gap-6">
          <ConfigPanelHeader
            title={title}
            canUpdate
            isEdit={Boolean(draft)}
            isSubmitting={busy}
            onEdit={edit}
            onResetForm={edit}
            onCancel={() => {
              setDraft(null)
              setError('')
            }}
          />
          <fieldset disabled={disabled} className="grid min-w-0 grid-cols-1 gap-6 sm:grid-cols-2">
            {policyFields[tab].map(field => (
              <label className="grid min-w-0 content-start gap-2 text-sm" key={field.key}>
                {field.label}
                {field.kind === 'flag' ? (
                  <Switch
                    aria-label={field.label}
                    name={field.key}
                    disabled={disabled}
                    checked={values[field.key] === true}
                    onCheckedChange={value => updateField(field.key, value)}
                  />
                ) : field.kind === 'select' ? (
                  <Select
                    name={field.key}
                    disabled={disabled}
                    items={field.choices}
                    value={String(values[field.key])}
                    onValueChange={value => {
                      if (value !== null) updateField(field.key, value)
                    }}
                  >
                    <SelectTrigger aria-label={field.label} className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {Object.entries(field.choices).map(([value, label]) => (
                        <SelectItem key={value} value={value}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : field.kind === 'singleLine' || field.kind === 'number' ? (
                  <Input
                    type={field.kind === 'number' ? 'number' : 'text'}
                    required={field.kind === 'number'}
                    min={field.kind === 'number' ? field.min : undefined}
                    max={field.kind === 'number' ? field.max : undefined}
                    name={field.key}
                    value={String(values[field.key])}
                    onChange={event => updateField(field.key, event.target.value)}
                  />
                ) : (
                  <Textarea
                    name={field.key}
                    className="h-32 resize-none overflow-auto"
                    value={show(values[field.key])}
                    onChange={event => updateField(field.key, event.target.value)}
                    placeholder={field.kind === 'lines' ? '每行一项' : undefined}
                  />
                )}
              </label>
            ))}
          </fieldset>
          {error && (
            <p role="alert" className="text-destructive">
              {error}
            </p>
          )}
        </form>
      ) : query.isError ? (
        <ConfigPanelError onRetry={() => void query.refetch()} />
      ) : (
        <ConfigPanelSkeleton fields={policyFields[tab].length} />
      )}
      {tab === 'database-connections' && query.isSuccess && <Drivers session={session} />}
      {tab === 'snmp' && query.isSuccess && <SnmpRunnerActions session={session} />}
      {tab === 'snmp' && session && <OidLibraries key={session} session={session} />}
      {tab === 'snmp' && query.data && (
        <p className="text-sm text-muted-foreground">
          执行器：{query.data.running ? '运行中' : '未就绪'}。当前修订：{query.data.activeRevision || '无'}
          。保存只更新平台采集配置，不会立即下发至设备。
        </p>
      )}
    </section>
  )
}

function SnmpRunnerActions({ session }: { session: string | null }) {
  const client = useQueryClient()
  const publish = useMutation({
    mutationFn: () => publishSnmpPolicy(session),
    retry: false,
    onSuccess: () => client.invalidateQueries({ queryKey: ['platform-policy', session, 'snmp'] })
  })
  const check = useMutation({ mutationFn: testSnmpRunner, retry: false })
  return (
    <div className="space-y-2">
      <Button variant="outline" disabled={check.isPending} onClick={() => check.mutate()}>
        {check.isPending ? '正在检查运行器…' : '测试运行器连接'}
      </Button>
      <Button className="ms-2" variant="outline" disabled={publish.isPending} onClick={() => publish.mutate()}>
        {publish.isPending ? '正在下发…' : '下发已保存的配置'}
      </Button>
      {publish.isError && <p role="alert">{publish.error.message}</p>}
      {publish.data && (
        <p role={publish.data.status === 'reloaded' ? 'status' : 'alert'}>
          {publish.data.status === 'reloaded' ? '运行器已确认并激活修订' : '运行器未确认，已撤回候选修订'}：
          {publish.data.desiredRevision}
        </p>
      )}
      {check.isError && <p role="alert">{check.error.message}</p>}
      {check.data && (
        <p role="status">
          运行器{check.data.status === 'ok' ? '就绪' : '未就绪'}，耗时 {check.data.latencyMs} 毫秒。当前修订：
          {check.data.sampleData.activeRevision || '无'}；预期修订：{check.data.sampleData.desiredRevision || '无'}。
        </p>
      )}
    </div>
  )
}

function Drivers({ session }: { session: string | null }) {
  const list = useQuery({
    queryKey: ['platform-drivers', session],
    enabled: !!session,
    queryFn: ({ signal }) => getDrivers(signal)
  })
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const lock = useRef(false)
  async function upload(file?: File) {
    if (!file || lock.current) return
    if (!list.data?.some(row => row.spec.size === file.size)) {
      setError('文件大小与支持的厂商版本不符')
      return
    }
    lock.current = true
    setBusy(true)
    setError('')
    try {
      await importDriver(file, session)
      if (session === getSessionId()) await list.refetch()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '导入失败')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return (
    <section aria-label="离线驱动" className="grid gap-3 border-t pt-4">
      <h3>厂商驱动</h3>
      {list.isError ? (
        <div role="alert">
          {list.error.message}{' '}
          <Button variant="ghost" onClick={() => void list.refetch()}>
            重新加载
          </Button>
        </div>
      ) : (
        <ul>
          {list.data?.map(row => (
            <li key={row.id} className="py-1 break-all">
              {row.spec.artifact} · {row.installed ? '已安装' : '待导入'}
              <small className="block text-muted-foreground">SHA-256：{row.spec.sha256}</small>
            </li>
          ))}
        </ul>
      )}
      <label>
        导入厂商 JDBC 文件
        <Input
          disabled={!list.isSuccess || busy}
          type="file"
          accept=".jar"
          onChange={e => {
            const file = e.target.files?.[0]
            e.target.value = ''
            void upload(file)
          }}
        />
      </label>
      {error && <p role="alert">{error}</p>}
    </section>
  )
}
