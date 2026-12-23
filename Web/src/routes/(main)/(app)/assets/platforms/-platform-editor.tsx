import { ChoiceField } from '@/components/choice-field'
import { deviceGroupChoices } from '@/lib/api/asset-groups'
import { MonitoringFields } from '@/components/monitoring-fields'
import { newMonitoring, readMonitoringDraft, monitoringPayload, type MonitoringDraft } from '@/lib/device-monitoring'
import { useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { DeviceProbeFields } from '@/components/device-probe-fields'
import { effectiveProbes, validProbePorts } from '@/lib/device-probes'
import { ConnectionMethods } from '@/components/connection-methods'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { EntityDrawer, useDrawerExit } from '@/components/entity-drawer'
import { Input } from '@/components/ui/input'
import { protocols, wizardOptions } from '@/lib/api/device-wizard'
import { savePlatform, type PlatformPreset } from '@/lib/api/platforms'
import { http } from '@/lib/http'

const select = 'h-9 rounded-md border bg-background px-2'
const systems = ['windows', 'linux', 'unix', 'other', 'cisco', 'h3c', 'huawei', 'directory', 'cloud', 'web']
const initial = {
  systemType: 'linux',
  protocol: 'ssh',
  layout: { methods: [{ protocol: 'ssh', port: 22 }], accounts: [] },
  groupName: 'DEFAULT',
  rdpValidateCertificate: true
}

export function PlatformEditor({
  session,
  preset,
  close,
  saved
}: {
  session: string | null
  preset?: PlatformPreset
  close: () => void
  saved: () => void
}) {
  const { exitRef, afterExit } = useDrawerExit()
  const [name, setName] = useState(preset?.name ?? '')
  const [defaults, set] = useState<PlatformPreset['defaults']>(() => structuredClone(preset?.defaults ?? initial))
  const [initialMonitoring] = useState(() => {
    try {
      return {
        draft: preset?.defaults.monitoring ? readMonitoringDraft(preset.defaults.monitoring) : null,
        invalid: false
      }
    } catch {
      return { draft: null, invalid: true }
    }
  })
  const [monitoring, setMonitoring] = useState<MonitoringDraft | null>(initialMonitoring.draft)
  const [busy, setBusy] = useState(false),
    pending = useRef(false)
  const [error, report] = useState('')
  const options = useQuery({
    queryKey: ['device-wizard', session],
    queryFn: ({ signal }) => wizardOptions(signal),
    gcTime: 0
  })
  const nodes = useQuery({
    queryKey: ['wizard-nodes', session],
    queryFn: ({ signal }) => http.get<{ id: string; name: string }[]>('/my-assets/device-nodes', { signal })
  })
  const methods = defaults.layout?.methods ?? [],
    accounts = defaults.layout?.accounts ?? []
  const title = preset ? '编辑连接选型' : '新增连接选型'
  const templates =
    options.data?.credentials.filter(
      c => c.category === 'account-template' && methods.some(m => m.protocol === c.protocol)
    ) ?? []
  const form = (
    <form
      className="grid gap-4 overflow-y-auto p-4"
      onSubmit={async e => {
        e.preventDefault()
        if (initialMonitoring.invalid || pending.current || !options.isSuccess || !nodes.isSuccess) return
        const probeConfig = effectiveProbes(defaults.probeConfig, options.data.probePolicy)
        if (!validProbePorts(probeConfig)) {
          report('探测端口必须是 1 至 65535 的整数')
          return
        }
        pending.current = true
        setBusy(true)
        report('')
        try {
          await savePlatform(
            {
              name: name.trim(),
              defaults: { ...defaults, probeConfig, monitoring: monitoring ? monitoringPayload(monitoring) : null }
            },
            preset ? 'update' : 'create',
            session
          )
          afterExit(saved)
        } catch (reason) {
          report(reason instanceof Error ? reason.message : '保存失败')
        } finally {
          pending.current = false
          setBusy(false)
        }
      }}
    >
      <fieldset disabled={busy || !options.isSuccess || !nodes.isSuccess} className="grid gap-3">
        <label>
          选型名称
          <Input required maxLength={64} disabled={!!preset} value={name} onChange={e => setName(e.target.value)} />
        </label>
        <label className="grid">
          系统类型
          <ChoiceField
            className={select}
            required
            value={defaults.systemType}
            onValueChange={value => set({ ...defaults, systemType: value })}
            aria-label="系统类型"
            options={[
              ...systems.map(s => ({ value: s, label: s === 'unix' ? 'Unix / BSD / AIX / macOS' : s })),
              ...protocols
                .filter(p => p.available && p.value.startsWith('db:'))
                .map(p => ({ value: p.value, label: p.label }))
            ]}
          />
        </label>
        <ConnectionMethods
          methods={methods}
          preferred={defaults.protocol ?? ''}
          change={(next, preferred) =>
            set({
              ...defaults,
              protocol:
                preferred ?? (next.some(m => m.protocol === defaults.protocol) ? defaults.protocol : next[0]?.protocol),
              layout: {
                methods: next,
                accounts: accounts.filter(id =>
                  options.data?.credentials.some(c => c.id === id && next.some(m => m.protocol === c.protocol))
                )
              }
            })
          }
        />
        {methods.some(m => m.protocol === 'rdp') && (
          <label>
            <input
              type="checkbox"
              checked={defaults.rdpValidateCertificate ?? true}
              onChange={e => set({ ...defaults, rdpValidateCertificate: e.target.checked })}
            />{' '}
            验证 RDP 服务器证书
          </label>
        )}
        <fieldset>
          <legend>默认账户模板</legend>
          {templates.length
            ? templates.map(c => (
                <label key={c.id} className="block">
                  <input
                    type="checkbox"
                    checked={accounts.includes(c.id)}
                    onChange={e =>
                      set({
                        ...defaults,
                        layout: {
                          methods,
                          accounts: e.target.checked ? [...accounts, c.id] : accounts.filter(id => id !== c.id)
                        }
                      })
                    }
                  />{' '}
                  {c.name} · {c.protocol}
                </label>
              ))
            : '无匹配的账户模板'}
        </fieldset>
        <label className="grid">
          默认分组
          <ChoiceField
            className={select}
            required
            value={defaults.groupId ?? defaults.groupName}
            onValueChange={value => set({ ...defaults, groupId: value })}
            aria-label="默认分组"
            options={deviceGroupChoices(options.data?.groups ?? [])}
          />
        </label>
        <label className="grid">
          设备负责人
          <ChoiceField
            className={select}
            value={defaults.ownerId ?? ''}
            onValueChange={value => set({ ...defaults, ownerId: value || null })}
            aria-label="设备负责人"
            options={[
              { value: '', label: '不指定' },
              ...(options.data?.owners.map(u => ({ value: u.id, label: u.username })) ?? [])
            ]}
          />
        </label>
        <label className="grid">
          分配节点
          <ChoiceField
            className={select}
            value={defaults.nodeId ?? ''}
            onValueChange={value => set({ ...defaults, nodeId: value || null })}
            aria-label="分配节点"
            options={[
              { value: '', label: '不指定' },
              ...(nodes.data?.map(n => ({ value: n.id, label: n.name })) ?? [])
            ]}
          />
        </label>
        {initialMonitoring.invalid ? (
          <p role="alert">选型的监控配置不完整，请重新读取；本次无法保存。</p>
        ) : (
          <>
            <label>
              <input
                type="checkbox"
                checked={monitoring !== null}
                onChange={e => setMonitoring(e.target.checked ? structuredClone(newMonitoring) : null)}
              />{' '}
              预配置 SNMP
            </label>
            {monitoring && <MonitoringFields value={monitoring} change={setMonitoring} />}
          </>
        )}
        {options.data && (
          <DeviceProbeFields
            policy={options.data.probePolicy}
            config={effectiveProbes(defaults.probeConfig, options.data.probePolicy)}
            onChange={probeConfig => set({ ...defaults, probeConfig })}
          />
        )}
        <label>
          备注
          <Input
            maxLength={1000}
            value={defaults.description ?? ''}
            onChange={e => set({ ...defaults, description: e.target.value })}
          />
        </label>
      </fieldset>
      {(options.isError || nodes.isError) && <p role="alert">无法加载可用模板、分组或节点，请关闭后重试。</p>}
      {error && <p role="alert">{error}</p>}
      <div className="flex justify-end gap-2">
        <Button type="button" variant="outline" disabled={busy} onClick={() => afterExit(close)}>
          取消
        </Button>
        <Button
          type="submit"
          disabled={initialMonitoring.invalid || busy || !name.trim() || !options.isSuccess || !nodes.isSuccess}
        >
          保存
        </Button>
      </div>
    </form>
  )
  return preset ? (
    <EntityDrawer
      exitRef={exitRef}
      open
      title={title}
      onClose={close}
      closeDisabled={busy}
      canClose={() => !pending.current}
    >
      {form}
    </EntityDrawer>
  ) : (
    <Dialog
      open
      onOpenChange={v => {
        if (!v && !pending.current) close()
      }}
    >
      <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        {form}
      </DialogContent>
    </Dialog>
  )
}
