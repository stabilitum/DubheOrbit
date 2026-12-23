import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { IamPermissions } from '@/security/iam-permissions'

import type { WorkspaceGrant } from '@/lib/terminal-protocol'

type DirectoryDevice = { id: string; name: string; protocols: string[]; preferredProtocol?: string }

/** 只用当前身份的目录选择协议，同一设备的不同协议各自保留会话。 */
export function resolveWorkspaceTarget(
  directory: { canConnect: boolean; items: DirectoryDevice[] },
  id: string,
  tabs: Pick<WorkspaceGrant, 'device' | 'protocol' | 'sessionId'>[],
  requested?: string
) {
  const device = directory.items.find(item => item.id === id)
  const preferred = device?.preferredProtocol
  const protocol = requested ?? (preferred && device.protocols.includes(preferred) ? preferred : device?.protocols[0])
  if (!directory.canConnect || !device || !protocol || !device.protocols.includes(protocol)) return null
  const existing = tabs.find(tab => tab.device.id === id && tab.protocol === protocol)
  return { id, name: device.name, protocol, existing: existing?.sessionId }
}

export const remotePath = '/terminal'
export const directoryPermissions = [
  IamPermissions.remoteProtocolSsh,
  IamPermissions.remoteProtocolRdp,
  IamPermissions.remoteProtocolVnc,
  IamPermissions.remoteProtocolTelnet,
  IamPermissions.remoteProtocolDatabase
]
const name = 'adms-remote-workspace'
const requestEvent = 'adms:remote-select-device'
let latestSelection = 0

function isWorkspace(location: Location, origin: string) {
  return location.origin === origin && [remotePath, `${remotePath}/`].includes(location.pathname)
}

/** 仅在已验证会话内复用本站工作区。待选设备只保存在发起页的内存中。 */
export function focusRemoteWorkspace(device?: string): boolean {
  const session = getSessionId()
  if (!session) return false
  const target = window.open('', name)
  if (!target) return false
  const dest = new URL(remotePath, window.location.origin)
  try {
    if (!isWorkspace(target.location, dest.origin)) {
      target.location.replace(dest.href)
    }
  } catch {
    target.location.replace(dest.href)
  }
  target.focus()
  if (!device) return true
  const selection = ++latestSelection
  const requestId = crypto.randomUUID()
  const signal = getSessionSignal()
  const deadline = Date.now() + 15_000
  function send() {
    if (!target || target.closed || signal.aborted || selection !== latestSelection || Date.now() >= deadline) return
    try {
      if (isWorkspace(target.location, dest.origin)) {
        const message = new CustomEvent(requestEvent, { cancelable: true, detail: { session, device, requestId } })
        if (!target.dispatchEvent(message)) return
      }
    } catch {
      // 跨源旧窗口跳转的短暂阶段不可读；等待同源页面就绪后再投递。
    }
    window.setTimeout(send, 150)
  }
  send()
  return true
}

/** 接收方独立检查登录摘要，调用者随后通过 RDaemon 重新获取该台设备。 */
export function onWorkspaceDevice(select: (device: string) => void) {
  let lastRequest: string | undefined
  const listener = (event: Event) => {
    const payload = (event as CustomEvent).detail
    if (!payload?.session || payload.session !== getSessionId()) return
    if (typeof payload.device !== 'string' || !payload.device.length || payload.device.length > 64) return
    if (typeof payload.requestId !== 'string') return
    event.preventDefault()
    if (payload.requestId === lastRequest) return
    lastRequest = payload.requestId
    select(payload.device)
  }
  window.addEventListener(requestEvent, listener)
  return () => window.removeEventListener(requestEvent, listener)
}
