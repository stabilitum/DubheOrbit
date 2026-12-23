import { ChoiceField } from '@/components/choice-field'
import type { InventoryDevice } from '@/lib/api/inventory'
import { EntityDrawer, useDrawerExit } from '@/components/entity-drawer'
import { DrawerFooter } from '@/components/ui/drawer'
import { DeviceProbeFields } from '@/components/device-probe-fields'
import { describeProbes } from '@/lib/device-probes'
import { ConnectionMethods } from '@/components/connection-methods'
import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList
} from '@/components/ui/combobox'
import { Table, TableBody, TableCaption, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { useAuthStore } from '@/stores/auth/auth-provider'
import { FilterSelect } from '@/components/filter-select'
import { usePermission } from '@/hooks/use-permission'
import { IamPermissions } from '@/security/iam-permissions'
import { getSessionId } from '@/lib/auth-session'
import { defaultGroup, wizardGroups } from '@/lib/device-group'
import { http } from '@/lib/http'
import {
  boundAccounts,
  databaseCatalogLabel,
  connection,
  discover,
  fromDevice,
  fromPreset,
  methodAccount,
  protocols,
  saveDraft,
  systemCards,
  testDraft,
  wizardOptions,
  type Draft
} from '@/lib/api/device-wizard'
import type { DeviceMethod, PlatformPreset } from '@/lib/api/platforms'
import { CredentialEditor } from '../credentials/-editor'

const field = 'h-9 min-w-0 rounded-md border bg-background px-2'
const protocolLabel = (value: string) => protocols.find(p => p.value === value)?.label ?? value
export function DeviceWizard({
  session,
  initialDevice,
  close,
  saved
}: {
  session: string | null
  initialDevice?: InventoryDevice
  close: () => void
  saved: (message: string) => void
}) {
  const { exitRef, afterExit } = useDrawerExit()
  const { hasPermission } = usePermission()
  const userId = useAuthStore(state => state.user?.id)
  const options = useQuery({
    queryKey: ['device-wizard', session],
    queryFn: ({ signal }) => wizardOptions(signal),
    staleTime: 0,
    gcTime: 0
  })
  const nodes = useQuery({
    queryKey: ['wizard-nodes', session],
    queryFn: ({ signal }) => http.get<{ id: string; name: string }[]>('/my-assets/device-nodes', { signal })
  })
  const [step, go] = useState(initialDevice ? 1 : 0),
    [chosenLabel, setLabel] = useState(''),
    [search, setSearch] = useState(''),
    [changedDraft, setDraft] = useState<Draft | null>(null)
  const [error, report] = useState(''),
    [busy, working] = useState(false),
    [editor, edit] = useState(false),
    [pick, choose] = useState('')
  const [review, setReview] = useState<{ status: string; deviceId?: string } | null>(null),
    [foundKey, setFoundKey] = useState<{ hostKeyLine: string; fingerprint: string } | null>(null)
  const revision = useRef(0)
  const groupChosen = useRef(!!initialDevice)
  const active = useRef<AbortController | null>(null),
    creating = useRef(false)
  useEffect(
    () => () => {
      revision.current++
      active.current?.abort()
    },
    [session]
  )
  const data = options.data,
    draft =
      changedDraft ??
      (initialDevice
        ? fromDevice(
            initialDevice,
            data?.platforms.find(p => p.name === initialDevice.type)
          )
        : null),
    cards = data && draft ? systemCards(data.platforms).filter(s => s.type === draft.systemType) : [],
    label = chosenLabel || cards.find(s => s.label === draft?.type)?.label || cards[0]?.label || '',
    preset = data?.platforms.find(p => p.name === draft?.type && p.defaults.systemType === draft?.systemType)
  const departmentId = draft?.departmentId ?? data?.departments.find(department => department.home)?.id
  const owners = data?.owners.filter(owner => departmentId && owner.departments.includes(departmentId)) ?? []
  const groupOptions = wizardGroups(data?.groups ?? [], departmentId)
  const coOwners = owners.filter(owner => owner.id !== (draft?.ownerId || userId))
  function change(next: Draft) {
    active.current?.abort()
    active.current = null
    working(false)
    report('')
    setReview(null)
    setFoundKey(null)
    if (
      draft &&
      (next.address !== draft.address ||
        next.methods.find(m => m.protocol === 'ssh')?.port !== draft.methods.find(m => m.protocol === 'ssh')?.port)
    ) {
      next.sshHostKeyLine = ''
      next.sshHostKeyFingerprint = ''
    }
    revision.current++
    setDraft(next)
  }
  function apply(p: PlatformPreset, systemLabel: string) {
    if (data) {
      const next = fromPreset(
        p,
        { name: draft?.name ?? '', address: draft?.address ?? '' },
        data.credentials,
        data.probePolicy
      )
      next.departmentId = departmentId
      if (initialDevice && draft) next.groupName = draft.groupName
      groupChosen.current = !!initialDevice || groupOptions.some(group => group.groupId === next.groupName)
      if (!groupChosen.current) next.groupName = defaultGroup(next.address, groupOptions)
      change(next)
      setLabel(systemLabel)
      choose('')
      go(1)
    }
  }
  function methods(next: DeviceMethod[], preferred?: string) {
    if (!draft || !data) return
    const protocol =
      preferred ?? (next.some(m => m.protocol === draft.protocol) ? draft.protocol : (next[0]?.protocol ?? ''))
    const matches = boundAccounts(draft.accounts, data.credentials).filter(c => c.protocol === protocol)
    change({
      ...draft,
      methods: next,
      protocol,
      credentialId: protocol === draft.protocol ? draft.credentialId : (matches[0]?.id ?? '')
    })
  }
  async function advance() {
    if (!draft || !preset || !data || active.current || session !== getSessionId()) return
    const controller = new AbortController()
    active.current = controller
    working(true)
    report('')
    const current = () => !controller.signal.aborted && active.current === controller && session === getSessionId()
    try {
      if (rows.some(c => !c.protocol)) throw new Error('有已绑定的凭据不再可用，请移除或重新选择后核对')
      if (step === 2 && review) {
        creating.current = true
        const message = await saveDraft(draft, preset, session, controller.signal, initialDevice)
        if (current()) afterExit(() => saved(message))
        return
      }
      connection(draft)
      if (
        draft.protocol !== 'nfs' &&
        !data.credentials.some(c => c.id === draft.credentialId && c.protocol === draft.protocol)
      )
        throw new Error('首选协议与所选凭据不匹配')
      const mayTest = hasPermission(IamPermissions.assetsDeviceTest)
      if (draft.methods.some(m => m.protocol === 'ssh') && !draft.sshHostKeyLine.trim()) {
        if (!mayTest) throw new Error('请在高级连接参数中填写经独立核对的 SSH 主机公钥')
        const key = await discover(draft, controller.signal)
        if (current()) setFoundKey(key)
        return
      }
      let result: { status: string; deviceId?: string } = { status: '未测试：当前账号无试连权限' }
      if (mayTest) {
        try {
          result = await testDraft(draft, controller.signal)
        } catch (err) {
          if (current()) {
            result = { status: '连接测试失败' }
            report(err instanceof Error ? err.message : '无法完成试连')
          }
        }
      }
      if (current()) {
        setReview(result)
        go(2)
      }
    } catch (err) {
      if (current()) report(err instanceof Error ? err.message : '操作未完成')
    } finally {
      if (active.current === controller) {
        active.current = null
        creating.current = false
        working(false)
      }
    }
  }
  const rows = draft && data ? boundAccounts(draft.accounts, data.credentials) : []
  const accountProtocols = draft
    ? [...new Set([draft.protocol, ...draft.methods.map(m => m.protocol)])].filter(p => p !== 'nfs')
    : []
  const cannotAddAccount = !accountProtocols.length || rows.length >= 64
  const actions = (
    <>
      <Button variant="outline" disabled={busy && step === 2} onClick={() => afterExit(close)}>
        取消
      </Button>
      {step > (initialDevice ? 1 : 0) && (
        <Button
          variant="outline"
          disabled={busy}
          onClick={() => {
            if (draft) change({ ...draft })
            go(step - 1)
          }}
        >
          上一步
        </Button>
      )}
      {step > 0 && (
        <Button
          disabled={
            busy ||
            !draft ||
            !!foundKey ||
            !data ||
            (!!draft?.ownerId && !data.owners.some(o => o.id === draft.ownerId))
          }
          onClick={() => void advance()}
        >
          {busy ? '处理中…' : step === 1 ? '测试并核对' : '完成'}
        </Button>
      )}
    </>
  )
  const contents = (
    <>
      {initialDevice && data && !draft && (
        <p role="alert">原设备的选型、连接或认证配置不完整，无法安全编辑。请核对平台和凭据。</p>
      )}
      <ol aria-label={initialDevice ? '编辑设备步骤' : '添加设备步骤'} className="flex items-center">
        {['选择系统', '配置设备', '核对并完成'].map((s, i) => (
          <li
            key={s}
            aria-current={i === step ? 'step' : undefined}
            className="flex flex-1 items-center gap-2 after:mx-2 after:h-px after:flex-1 after:bg-border last:after:hidden"
          >
            <span
              className={`grid size-7 place-items-center rounded-full border ${i === step ? 'bg-primary text-primary-foreground' : ''}`}
            >
              {i + 1}
            </span>
            {s}
          </li>
        ))}
      </ol>
      {options.isPending && <p>加载设备选型和权限范围内的选项…</p>}
      {options.isError && (
        <p role="alert">
          加载配置失败。<Button onClick={() => void options.refetch()}>重试</Button>
        </p>
      )}
      {data && step === 0 && (
        <>
          <Input
            aria-label="搜索系统"
            placeholder="搜索系统或数据库"
            value={search}
            onChange={e => setSearch(e.target.value)}
          />
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            {systemCards(data.platforms)
              .filter(s => s.label.toLowerCase().includes(search.trim().toLowerCase()))
              .map(s => (
                <Button
                  variant="outline"
                  key={s.label}
                  onClick={() => {
                    const choices = data.platforms.filter(p => p.defaults.systemType === s.type)
                    const p = choices.find(p => p.preferred) ?? choices.find(p => p.name === s.label) ?? choices[0]
                    if (p) apply(p, s.label)
                  }}
                >
                  {s.label}
                </Button>
              ))}
          </div>
          {!data.platforms.length && <p>当前租户没有可用的连接选型。</p>}
        </>
      )}
      {data && draft && step === 1 && (
        <fieldset disabled={busy} className="grid gap-4">
          <label>
            设备名称
            <Input value={draft.name} maxLength={128} onChange={e => change({ ...draft, name: e.target.value })} />
          </label>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label>
              设备平台
              <Input value={label} readOnly />
            </label>
            <label className="grid">
              连接选型
              <ChoiceField
                className={field}
                value={draft.type}
                onValueChange={value => {
                  const p = data.platforms.find(p => p.name === value && p.defaults.systemType === draft.systemType)
                  if (p) apply(p, label)
                }}
                aria-label="连接选型"
                options={data.platforms
                  .filter(p => p.defaults.systemType === draft.systemType)
                  .map(p => ({ value: p.name, label: p.name }))}
              />
            </label>
          </div>
          <label>
            设备地址
            <Input
              value={draft.address}
              maxLength={253}
              onChange={e =>
                change({
                  ...draft,
                  address: e.target.value,
                  groupName: groupChosen.current ? draft.groupName : defaultGroup(e.target.value, groupOptions)
                })
              }
            />
          </label>
          <ConnectionMethods methods={draft.methods} preferred={draft.protocol} change={methods} />
          <Table className="caption-top text-left">
            <TableCaption className="mt-0 pb-2 text-left">认证凭据</TableCaption>
            <TableHeader>
              <TableRow>
                {['首选', '账户名称', '协议', '操作'].map(h => (
                  <TableHead key={h}>{h}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(c => (
                <TableRow key={c.id}>
                  <TableCell>
                    <input
                      aria-label={`使用 ${c.name}`}
                      type="radio"
                      disabled={c.protocol !== draft.protocol}
                      checked={draft.credentialId === c.id}
                      onChange={() => change({ ...draft, credentialId: c.id })}
                    />
                  </TableCell>
                  <TableCell>{c.name}</TableCell>
                  <TableCell>{protocolLabel(c.protocol) || '—'}</TableCell>
                  <TableCell>
                    <Button
                      variant="link"
                      onClick={() =>
                        change({
                          ...draft,
                          accounts: draft.accounts.filter(id => id !== c.id),
                          credentialId: draft.credentialId === c.id ? '' : draft.credentialId
                        })
                      }
                    >
                      移除
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <div className="flex flex-wrap gap-2">
            {hasPermission(IamPermissions.assetsCredentialCreate) && (
              <Button variant="outline" disabled={cannotAddAccount} onClick={() => edit(true)}>
                手动添加
              </Button>
            )}
            <Button variant="outline" disabled={cannotAddAccount} onClick={() => choose('templates')}>
              模板添加
            </Button>
            <Button variant="outline" disabled={cannotAddAccount} onClick={() => choose('accounts')}>
              选择已有凭据
            </Button>
          </div>
          {!accountProtocols.length && <p>当前连接方式无需凭据。</p>}
          {rows.length >= 64 && <p>已达到 64 个账户上限，移除账户后可继续添加。</p>}
          {pick && !cannotAddAccount && (
            <ChoiceField
              aria-label="选择要添加的账户"
              className={field}
              value=""
              onValueChange={value => {
                const c = data.credentials.find(c => c.id === value)
                if (c && draft.accounts.length < 64) {
                  change({
                    ...draft,
                    accounts: [...draft.accounts, c.id],
                    credentialId: draft.credentialId || (c.protocol === draft.protocol ? c.id : '')
                  })
                  choose('')
                }
              }}
              options={[
                { value: '', label: `选择${pick === 'templates' ? '账户模板' : '账户凭据'}` },
                ...data.credentials
                  .filter(
                    c =>
                      (c.category === 'account-template') === (pick === 'templates') &&
                      !draft.accounts.includes(c.id) &&
                      draft.methods.some(m => m.protocol === c.protocol)
                  )
                  .map(c => ({ value: c.id, label: `${c.name} · ${protocolLabel(c.protocol)}` }))
              ]}
            />
          )}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {!initialDevice && (
              <FilterSelect
                label="归属部门"
                value={departmentId ?? ''}
                options={data.departments.map(department => ({ value: department.id, label: department.name }))}
                onValueChange={id => {
                  if (!id || id === departmentId) return
                  groupChosen.current = false
                  change({ ...draft, departmentId: id, ownerId: '', coOwnerIds: [], groupName: 'DEFAULT' })
                }}
              />
            )}
            <FilterSelect
              label="设备分组"
              value={draft.groupName}
              options={[
                { value: 'DEFAULT', label: '默认分组' },
                ...groupOptions.map(group => ({ value: group.groupId, label: group.groupName }))
              ]}
              onValueChange={groupName => {
                if (!groupName) return
                groupChosen.current = true
                change({ ...draft, groupName })
              }}
            />
            <div className="grid gap-1">
              <label htmlFor="device-owner">设备负责人</label>
              <Combobox
                disabled={Boolean(initialDevice)}
                items={initialDevice ? data.owners : owners}
                itemToStringLabel={owner => owner.username}
                value={data.owners.find(owner => owner.id === draft.ownerId) ?? null}
                onValueChange={owner =>
                  change({
                    ...draft,
                    ownerId: owner?.id ?? '',
                    coOwnerIds: draft.coOwnerIds?.filter(id => id !== (owner?.id ?? userId))
                  })
                }
              >
                <ComboboxInput id="device-owner" placeholder="默认由创建者负责" showClear={!initialDevice} />
                <ComboboxContent>
                  <ComboboxEmpty>没有匹配的用户</ComboboxEmpty>
                  <ComboboxList>
                    {(owner: (typeof data.owners)[number]) => (
                      <ComboboxItem key={owner.id} value={owner}>
                        {owner.username}
                      </ComboboxItem>
                    )}
                  </ComboboxList>
                </ComboboxContent>
              </Combobox>
            </div>
          </div>
          {!initialDevice && (
            <div className="grid gap-1">
              <label htmlFor="device-co-owners">协管（最多 16 名）</label>
              <Combobox
                multiple
                items={coOwners}
                itemToStringLabel={owner => owner.username}
                value={coOwners.filter(owner => draft.coOwnerIds?.includes(owner.id))}
                onValueChange={selected => change({ ...draft, coOwnerIds: selected.map(owner => owner.id) })}
              >
                <ComboboxInput id="device-co-owners" placeholder="搜索协管用户名" />
                <ComboboxContent>
                  <ComboboxEmpty>没有匹配的用户</ComboboxEmpty>
                  <ComboboxList>
                    {(owner: (typeof owners)[number]) => (
                      <ComboboxItem
                        key={owner.id}
                        value={owner}
                        disabled={(draft.coOwnerIds?.length ?? 0) >= 16 && !draft.coOwnerIds?.includes(owner.id)}
                      >
                        {owner.username}
                      </ComboboxItem>
                    )}
                  </ComboboxList>
                </ComboboxContent>
              </Combobox>
              <span>
                {coOwners
                  .filter(owner => draft.coOwnerIds?.includes(owner.id))
                  .map(owner => owner.username)
                  .join('、')}
              </span>
            </div>
          )}
          {nodes.data && (
            <label className="grid">
              节点
              <ChoiceField
                className={field}
                value={draft.nodeId}
                onValueChange={value => change({ ...draft, nodeId: value })}
                aria-label="节点"
                options={[{ value: '', label: '不绑定节点' }, ...nodes.data.map(n => ({ value: n.id, label: n.name }))]}
              />
            </label>
          )}
          {draft.methods.some(m => m.protocol === 'rdp') && (
            <label>
              <input
                type="checkbox"
                checked={draft.rdpValidateCertificate}
                onChange={e => change({ ...draft, rdpValidateCertificate: e.target.checked })}
              />{' '}
              验证服务器证书
            </label>
          )}
          {draft.methods.some(m => m.protocol === 'ssh') && (
            <details>
              <summary>高级连接参数</summary>
              <label>
                SSH 主机公钥（known_hosts）
                <Input
                  value={draft.sshHostKeyLine}
                  onChange={e => change({ ...draft, sshHostKeyLine: e.target.value, sshHostKeyFingerprint: '' })}
                />
              </label>
            </details>
          )}
          {foundKey && (
            <section aria-label="确认 SSH 主机身份" className="grid gap-2 rounded-md border p-3">
              <p>确认 SSH 主机身份：请通过可信渠道核对指纹</p>
              <code className="break-all">{foundKey.fingerprint}</code>
              <Button
                onClick={() =>
                  change({
                    ...draft,
                    sshHostKeyLine: foundKey.hostKeyLine,
                    sshHostKeyFingerprint: foundKey.fingerprint
                  })
                }
              >
                确认并使用
              </Button>
            </section>
          )}
          <DeviceProbeFields
            policy={data.probePolicy}
            config={draft.probeConfig}
            onChange={probeConfig => change({ ...draft, probeConfig })}
          />
          <label>
            备注
            <Input value={draft.description} onChange={e => change({ ...draft, description: e.target.value })} />
          </label>
        </fieldset>
      )}
      {draft && step === 2 && review && (
        <Table className="caption-top text-left">
          <TableCaption>登记信息与可连接性</TableCaption>
          <TableBody>
            {[
              [`${protocolLabel(draft.protocol)} 试连结果`, review.status],
              ...draft.methods
                .filter(m => databaseCatalogLabel(m.protocol))
                .map(m => [`${protocolLabel(m.protocol)} 工作台`, databaseCatalogLabel(m.protocol)]),
              ...draft.methods
                .filter(m => m.protocol !== draft.protocol)
                .map(m => [`${protocolLabel(m.protocol)} 试连结果`, '未测试（非首选协议）']),
              ...(review.deviceId ? [['SSH DeviceID', review.deviceId]] : []),
              ['设备名称', draft.name],
              ['设备平台', label],
              ['连接选型', draft.type],
              ['地址', draft.address],
              ['连接方式', draft.methods.map(m => `${protocolLabel(m.protocol)}:${m.port}`).join('、')],
              ['首选协议', protocolLabel(draft.protocol)],
              ['绑定凭据', rows.map(c => c.name).join('、')],
              ...draft.methods.map(m => [
                `${protocolLabel(m.protocol)} 连接凭据`,
                methodAccount(draft, m.protocol, rows)
              ]),
              ['设备分组', groupOptions.find(group => group.groupId === draft.groupName)?.groupName ?? '默认分组'],
              ['节点', nodes.data?.find(n => n.id === draft.nodeId)?.name ?? draft.nodeId],
              ...(!initialDevice
                ? [
                    ['归属部门', data?.departments.find(d => d.id === departmentId)?.name],
                    [
                      '协管',
                      coOwners
                        .filter(owner => draft.coOwnerIds?.includes(owner.id))
                        .map(owner => owner.username)
                        .join('、') || '无'
                    ]
                  ]
                : []),
              ['负责人', data?.owners.find(o => o.id === draft.ownerId)?.username],
              ['可用探测', describeProbes(draft.probeConfig)],
              ['备注', draft.description]
            ].map(([k, v]) => (
              <TableRow className="border-b" key={k}>
                <TableHead scope="row">{k}</TableHead>
                <TableCell className="max-w-sm break-words whitespace-normal">{v || '—'}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
      {editor && draft && (
        <CredentialEditor
          intent={{ kind: 'create', rows: [] }}
          session={session}
          scope="accounts"
          deviceProtocols={accountProtocols}
          writable={hasPermission(IamPermissions.assetsCredentialCreate)}
          close={() => edit(false)}
          saved={ids => {
            const snapshot = revision.current
            edit(false)
            void options.refetch().then(result => {
              if (snapshot !== revision.current || session !== getSessionId()) return
              const c = result.data?.credentials.find(c => c.id === ids[0])
              if (
                result.isSuccess &&
                c &&
                accountProtocols.includes(c.protocol) &&
                !draft.accounts.includes(c.id) &&
                draft.accounts.length < 64
              )
                change({
                  ...draft,
                  accounts: [...draft.accounts, c.id],
                  credentialId: draft.credentialId || (c.protocol === draft.protocol ? c.id : '')
                })
              else report('凭据已创建，请在已有凭据中选择')
            })
          }}
        />
      )}
    </>
  )
  if (initialDevice)
    return (
      <EntityDrawer
        exitRef={exitRef}
        open
        title="编辑设备"
        badge={initialDevice.name}
        width={48}
        onClose={close}
        canClose={() => !creating.current}
        closeDisabled={busy && step === 2}
      >
        <div className="grid min-h-0 flex-1 content-start gap-4 overflow-y-auto p-4">{contents}</div>
        <DrawerFooter>{actions}</DrawerFooter>
      </EntityDrawer>
    )
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open && !creating.current) close()
      }}
    >
      <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>添加设备</DialogTitle>
          <DialogDescription>选择系统与连接选型，核对试连结果后登记设备。</DialogDescription>
        </DialogHeader>
        {contents}
        <footer className="flex justify-end gap-2">{actions}</footer>
      </DialogContent>
    </Dialog>
  )
}
