export const DAEMON_WEBSOCKET_PATH = '/ws/connection' as const

export interface TerminalGrant {
  sessionId: string
  fileBrowser?: boolean
  connectionToken: string
  websocketPath: typeof DAEMON_WEBSOCKET_PATH
  device: { id: string; name: string }
  protocol: string
}

export type DatabaseGrant = { kind: 'database'; sessionId: string; device: TerminalGrant['device']; protocol: string }
export type WorkspaceGrant = TerminalGrant | DatabaseGrant

export function isDatabaseSessionId(value: unknown): value is string {
  return typeof value === 'string' && /^[a-f\d]{8}-[a-f\d]{4}-4[a-f\d]{3}-[89ab][a-f\d]{3}-[a-f\d]{12}$/i.test(value)
}

/** 服务端仅能选择预先约定的同源入口；票据只能出现在首帧。 */
export function terminalEndpoint(path: string, origin: string) {
  if (path !== DAEMON_WEBSOCKET_PATH) throw new Error('不允许的远程连接入口')
  const url = new URL(DAEMON_WEBSOCKET_PATH, origin)
  if (
    url.protocol !== 'https:' &&
    !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))
  ) {
    throw new Error('远程连接需要 HTTPS')
  }
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
  return url.href
}

export function encodeInstruction(args: (string | number)[]) {
  return (
    args
      .map(value => {
        const text = String(value)
        return `${Array.from(text).length}.${text}`
      })
      .join(',') + ';'
  )
}

export function isTerminalSessionId(value: unknown): value is string {
  return typeof value === 'string' && /^rs-[a-f\d]{8}-[a-f\d]{4}-4[a-f\d]{3}-[89ab][a-f\d]{3}-[a-f\d]{12}$/i.test(value)
}

/** 验证服务端响应的绑定关系，仅接收单次请求所需的字段。 */
export function readTerminalGrant(value: unknown, deviceId: string, protocol: string): TerminalGrant {
  const row = value as Partial<TerminalGrant> | null
  if (
    !isTerminalSessionId(row?.sessionId) ||
    row?.websocketPath !== DAEMON_WEBSOCKET_PATH ||
    typeof row.connectionToken !== 'string' ||
    !row.connectionToken ||
    row.device?.id !== deviceId ||
    typeof row.device.name !== 'string' ||
    typeof row.protocol !== 'string' ||
    row.protocol.toLowerCase() !== protocol.toLowerCase()
  ) {
    throw new Error('远程连接响应与所选设备不符')
  }
  return {
    fileBrowser: row.fileBrowser === true && row.protocol.toLowerCase() !== 'rdp',
    sessionId: row.sessionId,
    websocketPath: row.websocketPath,
    connectionToken: row.connectionToken,
    device: { id: deviceId, name: row.device.name },
    protocol: row.protocol
  }
}
