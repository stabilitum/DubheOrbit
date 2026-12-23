import { ChoiceField } from '@/components/choice-field'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { PasswordInput } from '@/components/password-input'
import type { MonitoringDraft } from '@/lib/device-monitoring'

export function MonitoringFields({ value, change }: { value: MonitoringDraft; change: (d: MonitoringDraft) => void }) {
  const patch = (p: Partial<MonitoringDraft>) => change({ ...value, ...p })
  const flag = (key: 'enabled' | 'bulkEnabled' | 'trapEnabled' | 'alertEnabled', label: string) => (
    <label>
      <input type="checkbox" checked={!!value[key]} onChange={e => patch({ [key]: e.target.checked })} /> {label}
    </label>
  )
  const numeric = (
    key: 'port' | 'maxRepetitions' | 'pollIntervalSeconds' | 'timeoutMs' | 'retryCount',
    label: string,
    min: number,
    max: number
  ) => (
    <label>
      {label}
      <Input
        type="number"
        min={min}
        max={max}
        required
        value={Number.isFinite(value[key]) ? value[key]! : ''}
        onChange={e => patch({ [key]: e.target.valueAsNumber })}
      />
    </label>
  )
  const choice = (
    key: 'version' | 'securityLevel' | 'authProtocol' | 'privProtocol',
    label: string,
    options: string[]
  ) => (
    <label>
      {label}
      <ChoiceField
        aria-label={label}
        value={value[key] ?? options[0]}
        onValueChange={value => patch({ [key]: value })}
        options={options.map(opt => ({ value: opt, label: opt }))}
      />
    </label>
  )
  const secret = (key: 'community' | 'authPassphrase' | 'privPassphrase', label: string) => (
    <div>
      {label}
      <PasswordInput
        aria-label={label}
        autoComplete="new-password"
        value={value[key] ?? ''}
        placeholder="已有密钥留空保留"
        onChange={e => patch({ [key]: e.target.value })}
      />
    </div>
  )
  const items = value.items ?? []
  const updateItem = (i: number, fields: Partial<(typeof items)[number]>) =>
    patch({ items: items.map((v, j) => (i === j ? { ...v, ...fields } : v)) })
  return (
    <fieldset className="grid gap-3">
      <legend>SNMP 监控</legend>
      {flag('enabled', '启用设备监控')}
      {choice('version', 'SNMP 版本', ['v1', 'v2c', 'v3'])}
      {numeric('port', 'SNMP 端口', 1, 65535)}
      {value.version !== 'v3' ? (
        secret('community', 'Community 字符串')
      ) : (
        <>
          {choice('securityLevel', '安全级别', ['noAuthNoPriv', 'authNoPriv', 'authPriv'])}
          <label>
            安全用户名
            <Input
              maxLength={255}
              value={value.securityName ?? ''}
              onChange={e => patch({ securityName: e.target.value })}
            />
          </label>
          <label>
            上下文名称
            <Input
              maxLength={255}
              value={value.contextName ?? ''}
              onChange={e => patch({ contextName: e.target.value })}
            />
          </label>
          {value.securityLevel && value.securityLevel !== 'noAuthNoPriv' && (
            <>
              {choice('authProtocol', '认证算法', ['none', 'MD5', 'SHA', 'SHA1'])}
              {secret('authPassphrase', '认证口令')}
            </>
          )}
          {value.securityLevel === 'authPriv' && (
            <>
              {choice('privProtocol', '加密算法', ['none', 'DES', 'AES', 'AES128'])}
              {secret('privPassphrase', '加密口令')}
            </>
          )}
        </>
      )}
      <div className="grid gap-2 sm:grid-cols-2">
        {numeric('pollIntervalSeconds', '轮询间隔（秒）', 5, 86400)}
        {numeric('timeoutMs', '超时（毫秒）', 100, 60000)}
        {numeric('retryCount', '重试次数', 0, 10)}
      </div>
      {value.version !== 'v1' && (
        <>
          {flag('bulkEnabled', '启用批量采集')}
          {value.bulkEnabled && numeric('maxRepetitions', '最大重复次数', 1, 1000)}
        </>
      )}
      {flag('trapEnabled', '接收 Trap')}
      {flag('alertEnabled', '启用告警')}
      <details>
        <summary>监控项（{items.length}）</summary>
        <div className="grid gap-3">
          {items.map((v, i) => (
            <fieldset key={v.id ?? i} className="grid gap-2 rounded-md border p-2 sm:grid-cols-2">
              <legend>监控项 {i + 1}</legend>
              {(
                [
                  ['name', '名称'],
                  ['key', '键'],
                  ['snmpOid', 'OID'],
                  ['preprocessing', '预处理'],
                  ['valueMapJson', '值映射 JSON']
                ] as const
              ).map(([k, label]) => (
                <label key={k}>
                  {label}
                  <Input
                    value={v[k] ?? ''}
                    required={['name', 'key', 'snmpOid'].includes(k)}
                    onChange={e => updateItem(i, { [k]: e.target.value })}
                  />
                </label>
              ))}
              <label>
                值类型
                <ChoiceField
                  value={v.valueType}
                  onValueChange={value => updateItem(i, { valueType: value })}
                  aria-label="值类型"
                  options={['text', 'unsigned', 'numeric', 'float'].map(t => ({ value: t, label: t }))}
                />
              </label>
              {(
                [
                  ['delaySeconds', '间隔（秒）', 0, 86400],
                  ['timeoutMs', '超时（毫秒）', 100, 60000]
                ] as const
              ).map(([k, label, min, max]) => (
                <label key={k}>
                  {label}
                  <Input
                    type="number"
                    min={min}
                    max={max}
                    required
                    value={Number.isFinite(v[k]) ? v[k] : ''}
                    onChange={e => updateItem(i, { [k]: e.target.valueAsNumber })}
                  />
                </label>
              ))}
              <label>
                <input
                  type="checkbox"
                  checked={v.enabled}
                  onChange={e => updateItem(i, { enabled: e.target.checked })}
                />{' '}
                启用此项
              </label>
              <Button type="button" variant="outline" onClick={() => patch({ items: items.filter((_, j) => i !== j) })}>
                移除此项
              </Button>
            </fieldset>
          ))}
          <Button
            type="button"
            variant="outline"
            disabled={items.length >= 512}
            onClick={() =>
              patch({
                items: [
                  ...items,
                  {
                    name: '',
                    key: '',
                    snmpOid: '',
                    valueType: 'text',
                    delaySeconds: value.pollIntervalSeconds,
                    timeoutMs: value.timeoutMs,
                    enabled: true
                  }
                ]
              })
            }
          >
            添加监控项
          </Button>
        </div>
      </details>
    </fieldset>
  )
}
