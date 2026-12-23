import { ChoiceField } from '@/components/choice-field'
import { useState, useRef, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'
import type { RuleFormProps } from '../-rule-list'
import { operators, type TriggerRule } from './-model'

type TargetOptions = { list: { id: string; name: string }[]; items: { id: string; name: string }[]; wildcard: boolean }

export function RuleForm({ session, row, busy, setBusy, done }: RuleFormProps<TriggerRule>) {
  const [name, setName] = useState(row?.name ?? '')
  const [scope, setScope] = useState(row && !row.deviceId ? 'all' : 'device')
  const [keyword, search] = useState('')
  const [device, setDevice] = useState(row?.deviceId ?? '')
  const [item, setItem] = useState(row?.itemId ?? '')
  const [operator, setOperator] = useState<TriggerRule['operator']>(row?.operator ?? 'gt')
  const [threshold, setThreshold] = useState(row?.threshold ?? '')
  const [seconds, setSeconds] = useState(String(row?.nodataSeconds ?? 300))
  const [level, setLevel] = useState(row?.level ?? 'WARN')
  const [enabled, setEnabled] = useState(row?.enabled ?? true)
  const [description, setDescription] = useState(row?.description ?? '')
  const [error, fail] = useState('')
  const lock = useRef(false)
  const devices = useQuery({
    queryKey: ['trigger-devices', session, keyword],
    retry: false,
    gcTime: 0,
    queryFn: ({ signal }) => http.get<TargetOptions>('/snmp/triggers/options', { query: { keyword }, signal })
  })
  const items = useQuery({
    queryKey: ['trigger-items', session, device],
    enabled: scope === 'device' && !!device,
    retry: false,
    gcTime: 0,
    queryFn: ({ signal }) =>
      http.get<TargetOptions>('/snmp/triggers/options', { query: { deviceId: device }, signal, silent: true })
  })
  const needsThreshold = operator !== 'change' && operator !== 'nodata'
  async function save(e: FormEvent) {
    e.preventDefault()
    if (lock.current) return
    lock.current = true
    setBusy(true)
    fail('')
    try {
      const opToken = await silentOperationToken(OpTokenScopes.snmpTriggerRuleWrite, session)
      if (session !== getSessionId()) throw new Error('登录身份已变更')
      await http.post(
        '/snmp/triggers',
        {
          id: row?.id,
          expectedRevision: row?.updatedAt,
          name: name.trim(),
          deviceId: scope === 'device' ? device : undefined,
          itemId: scope === 'device' && item ? item : undefined,
          operator,
          threshold: needsThreshold ? threshold.trim() : undefined,
          nodataSeconds: Number(seconds),
          level,
          enabled,
          description: description.trim() || undefined,
          opToken
        },
        { silent: true, skipAuthRefresh: true }
      )
      if (session === getSessionId()) done()
    } catch (err) {
      fail(err instanceof Error ? err.message : '保存失败，请重新读取规则。')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return (
    <form className="overflow-y-auto p-4" onSubmit={save}>
      <fieldset disabled={busy} className="grid gap-4">
        <label>
          规则名称
          <Input required maxLength={255} value={name} onChange={e => setName(e.target.value)} />
        </label>
        <label>
          监控范围
          <ChoiceField
            value={scope}
            onValueChange={value => {
              setScope(value)
              setItem('')
            }}
            aria-label="监控范围"
            options={[
              { value: 'device', label: '指定设备' },
              ...(devices.data?.wildcard ? [{ value: 'all', label: '本租户所有设备' }] : [])
            ]}
          />
        </label>
        {scope === 'device' && (
          <>
            <label>
              搜索设备
              <Input value={keyword} onChange={e => search(e.target.value)} placeholder="输入设备名称缩小范围" />
            </label>
            <label>
              目标设备
              <ChoiceField
                required
                value={device}
                onValueChange={value => {
                  setDevice(value)
                  setItem('')
                }}
                aria-label="目标设备"
                options={[
                  { value: '', label: '请选择设备' },
                  ...(device && !devices.data?.list.some(d => d.id === device)
                    ? [{ value: device, label: row?.deviceId === device ? (row.deviceName ?? device) : device }]
                    : []),
                  ...(devices.data?.list.map(d => ({ value: d.id, label: d.name })) ?? [])
                ]}
              />
            </label>
            {devices.isError && <p role="alert">无法读取设备目录。</p>}
            <label>
              监控项
              <ChoiceField
                value={item}
                disabled={!device}
                onValueChange={value => setItem(value)}
                aria-label="监控项"
                options={[
                  { value: '', label: '所有监控项' },
                  ...(item && !items.data?.items.some(i => i.id === item) ? [{ value: item, label: item }] : []),
                  ...(items.data?.items.map(i => ({ value: i.id, label: i.name })) ?? [])
                ]}
              />
            </label>
            {items.isError && <p role="alert">无法读取此设备的监控项。</p>}
          </>
        )}
        <label>
          触发条件
          <ChoiceField
            value={operator}
            onValueChange={value => setOperator(value as TriggerRule['operator'])}
            aria-label="触发条件"
            options={Object.entries(operators).map(([v, label]) => ({ value: v, label: label }))}
          />
        </label>
        {needsThreshold && (
          <label>
            阈值
            <Input required maxLength={255} value={threshold} onChange={e => setThreshold(e.target.value)} />
          </label>
        )}
        {operator === 'nodata' && (
          <label>
            无数据时长（秒）
            <Input
              type="number"
              min={60}
              max={7200}
              required
              value={seconds}
              onChange={e => setSeconds(e.target.value)}
            />
          </label>
        )}
        <label>
          告警级别
          <ChoiceField
            value={level}
            onValueChange={value => setLevel(value)}
            aria-label="告警级别"
            options={[
              { value: 'WARN', label: '警告' },
              { value: 'ERROR', label: '错误' }
            ]}
          />
        </label>
        <label className="flex items-center gap-2">
          <Checkbox checked={enabled} onCheckedChange={setEnabled} />
          启用规则
        </label>
        <label>
          备注
          <Textarea maxLength={1000} value={description} onChange={e => setDescription(e.target.value)} />
        </label>
        {error && <p role="alert">{error}</p>}
        <Button type="submit" disabled={busy || (scope === 'all' && !devices.data?.wildcard)}>
          {busy ? '正在保存…' : '保存规则'}
        </Button>
      </fieldset>
    </form>
  )
}
