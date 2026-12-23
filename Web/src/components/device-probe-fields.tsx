import type { ProbeConfig, ProbePolicy } from '@/lib/api/platforms'
import { effectiveProbes, probeKinds } from '@/lib/device-probes'
import { Input } from './ui/input'

export function DeviceProbeFields({
  config,
  policy,
  onChange
}: {
  config: ProbeConfig
  policy: ProbePolicy
  onChange: (value: ProbeConfig) => void
}) {
  return (
    <fieldset className="grid gap-2 rounded-md border p-3">
      <legend className="px-1">可用探测</legend>
      <div className="flex flex-wrap gap-3">
        {probeKinds.map(kind => (
          <label key={kind}>
            <input
              type="checkbox"
              disabled={!policy[kind]}
              checked={policy[kind] && config[kind]}
              onChange={e => onChange(effectiveProbes({ ...config, [kind]: e.target.checked }, policy))}
            />{' '}
            {kind.toUpperCase()}
          </label>
        ))}
      </div>
      {policy.http && config.http && (
        <div className="flex flex-wrap items-center gap-3">
          <label>
            HTTP 探测端口
            <Input
              type="number"
              min={1}
              max={65535}
              required
              value={config.httpPort || ''}
              onChange={e => onChange({ ...config, httpPort: Number(e.target.value) })}
            />
          </label>
          <label>
            <input
              type="checkbox"
              checked={config.https}
              onChange={e => onChange({ ...config, https: e.target.checked })}
            />{' '}
            使用 HTTPS
          </label>
        </div>
      )}
      {policy.udp && config.udp && (
        <label>
          UDP 探测端口
          <Input
            type="number"
            min={1}
            max={65535}
            required
            value={config.udpPort || ''}
            onChange={e => onChange({ ...config, udpPort: Number(e.target.value) })}
          />
        </label>
      )}
    </fieldset>
  )
}
