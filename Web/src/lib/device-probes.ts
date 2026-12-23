import type { ProbeConfig, ProbePolicy } from '@/lib/api/platforms'

export const probeKinds = ['tcp', 'http', 'arp', 'udp', 'syn'] as const
const initial: ProbeConfig = {
  tcp: true,
  http: false,
  arp: false,
  udp: false,
  syn: false,
  httpPort: 80,
  https: false,
  udpPort: 33434
}

export function effectiveProbes(config: ProbeConfig | null | undefined, policy: ProbePolicy): ProbeConfig {
  const result = { ...initial, ...config }
  for (const kind of probeKinds) result[kind] = !!result[kind] && policy[kind] === true
  if (!result.http && !validPort(result.httpPort)) result.httpPort = initial.httpPort
  if (!result.udp && !validPort(result.udpPort)) result.udpPort = initial.udpPort
  return result
}

function validPort(port: number) {
  return Number.isInteger(port) && port >= 1 && port <= 65535
}

export function validProbePorts(config: ProbeConfig) {
  return validPort(config.httpPort) && validPort(config.udpPort)
}

export function describeProbes(config: ProbeConfig) {
  return (
    probeKinds
      .filter(kind => config[kind])
      .map(kind => {
        if (kind === 'http') return `${config.https ? 'HTTPS' : 'HTTP'}:${config.httpPort}`
        if (kind === 'udp') return `UDP:${config.udpPort}`
        return kind.toUpperCase()
      })
      .join('、') || '未启用'
  )
}
