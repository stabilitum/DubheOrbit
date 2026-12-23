import Guacamole from 'guacamole-common-js'

import { bindClipboard } from './terminal-clipboard'
import { bindTransfers, type Transfer } from './terminal-transfers'

import { encodeInstruction, terminalEndpoint, type TerminalGrant } from './terminal-protocol'

/** 连接已经获得服务端授权的会话。返回的释放函数可重复调用；切换标签不调用它。 */
export function mountTerminal(
  host: HTMLElement,
  grant: TerminalGrant,
  signal: AbortSignal,
  report: (value: string) => void,
  tasks: (value: Transfer[]) => void,
  confirmPaste: (text: string) => void,
  connectionChanged?: (ready: boolean) => void,
  transferChanged?: (ready: boolean) => void
) {
  signal.throwIfAborted()
  const url = terminalEndpoint(grant.websocketPath, location.origin)
  const parser = new Guacamole.Parser()
  const decoder = new TextDecoder('utf-8', { fatal: true })
  const tunnel = new Guacamole.Tunnel()
  const client = new Guacamole.Client(tunnel)
  let socket: WebSocket | undefined
  let timer: ReturnType<typeof setTimeout> | undefined
  let closed = false
  let firstFrame = false
  const display = client.getDisplay()
  const screen = display.getElement()
  screen.tabIndex = 0
  screen.setAttribute('aria-label', '远程会话画布')
  host.append(screen)
  const input = document.createElement('textarea')
  input.className = 'sr-only'
  input.setAttribute('aria-label', '远程键盘输入')
  host.append(input)
  const acceptsInput = () =>
    !closed &&
    tunnel.isConnected() &&
    !document.hidden &&
    host.isConnected &&
    !host.closest('[hidden], [data-screen-locked="true"]')
  // 先登记浏览器粘贴组合键，再让协议键盘处理其余按键。
  const clipboard = bindClipboard(
    client,
    input,
    grant.protocol,
    acceptsInput,
    () => keyboard.reset(),
    report,
    confirmPaste
  )
  const keyboard = new Guacamole.Keyboard(input)
  const mouse = new Guacamole.Mouse(screen)
  const protocol = grant.protocol.toLowerCase()
  const transfers =
    protocol === 'rdp' || protocol === 'ssh'
      ? bindTransfers(client, tasks, report, undefined, protocol, transferChanged)
      : undefined
  const drag = (e: DragEvent) => {
    if (e.dataTransfer?.types.includes('Files')) e.preventDefault()
  }
  const drop = (e: DragEvent) => {
    drag(e)
    if (acceptsInput() && e.dataTransfer?.files.length) transfers?.upload(Array.from(e.dataTransfer.files))
  }
  host.addEventListener('dragover', drag)
  host.addEventListener('drop', drop)
  let density = 1
  let scale: 'fit' | number = 'fit'
  let lastScale = 1
  const dimensions = () => {
    const w = Math.max(1, host.clientWidth),
      h = Math.max(1, host.clientHeight)
    const ratio = Math.min(density, 8192 / w, 8192 / h)
    return { width: Math.max(1, Math.round(w * ratio)), height: Math.max(1, Math.round(h * ratio)), dpi: 96 }
  }
  const fit = () => {
    if (host.clientWidth && host.clientHeight && display.getWidth() && display.getHeight()) {
      lastScale =
        scale === 'fit'
          ? Math.min(host.clientWidth / display.getWidth(), host.clientHeight / display.getHeight())
          : scale
      display.scale(lastScale)
    }
  }
  let resizeTimer: ReturnType<typeof setTimeout> | undefined
  let lastSize: { width: number; height: number } | undefined
  const resize = () => {
    clearTimeout(resizeTimer)
    if (!acceptsInput()) return
    fit()
    resizeTimer = setTimeout(sendSize, 150)
  }
  function sendSize() {
    if (!acceptsInput()) return
    if (!host.clientWidth || !host.clientHeight || !tunnel.isConnected()) return
    const { width, height } = dimensions()
    if (width === lastSize?.width && height === lastSize.height) return
    lastSize = { width, height }
    client.sendSize(width, height)
  }
  const observer = new ResizeObserver(resize)
  const viewport = (mode: 'native' | 'fit' | 'larger' | 'smaller') => {
    scale =
      mode === 'fit'
        ? 'fit'
        : mode === 'native'
          ? 1
          : Math.max(0.1, Math.min(8, lastScale + (mode === 'larger' ? 0.1 : -0.1)))
    fit()
  }
  const quality = (mode: 'smooth' | 'balanced' | 'sharp') => {
    density =
      mode === 'balanced' ? 1 : mode === 'smooth' ? 0.75 : Math.min(2, Math.max(1, window.devicePixelRatio || 1))
    resize()
  }
  const combination = (action: 'attention' | 'run') => {
    if (!acceptsInput()) return
    const keys = action === 'attention' ? [0xffe3, 0xffe9, 0xffff] : [0xffeb, 114]
    keyboard.reset()
    for (const k of keys) client.sendKeyEvent(1, k)
    for (const k of keys.reverse()) client.sendKeyEvent(0, k)
  }
  function finish(message: string) {
    if (closed) return
    closed = true
    connectionChanged?.(false)
    clearTimeout(timer)
    clearTimeout(resizeTimer)
    display.onresize = undefined
    observer.disconnect()
    lockObserver.disconnect()
    document.removeEventListener('visibilitychange', visibilityChanged)
    clipboard.destroy()
    transfers?.destroy()
    host.removeEventListener('dragover', drag)
    host.removeEventListener('drop', drop)
    keyboard.reset()
    tunnel.setState(2)
    if (socket) {
      socket.onopen = socket.onmessage = socket.onclose = socket.onerror = null
      if (socket.readyState < WebSocket.CLOSING) socket.close()
    }
    client.disconnect()
    signal.removeEventListener('abort', dispose)
    input.removeEventListener('blur', releaseKeys)
    input.remove()
    window.removeEventListener('blur', releaseKeys)
    for (const name of ['mousedown', 'mouseup', 'auxclick', 'contextmenu'] as const)
      screen.removeEventListener(name, mousePaste, true)
    screen.removeEventListener('pointerdown', focus)
    screen.remove()
    report(message)
  }
  const dispose = () => finish('连接已关闭')
  const pressedKeys = new Set<number>()
  let heldPointer: { x: number; y: number } | undefined
  let resettingPointer = false
  const releaseKeys = () => {
    clipboard.cancelPendingPaste()
    keyboard.reset()
    resettingPointer = true
    try {
      mouse.reset()
      if (heldPointer) client.sendMouseState(heldPointer, true)
    } finally {
      heldPointer = undefined
      resettingPointer = false
    }
  }
  const visibilityChanged = () => {
    if (document.hidden) releaseKeys()
    else resize()
  }
  const lockObserver = new MutationObserver(releaseKeys)
  const lockScope = host.closest('[data-screen-locked]')
  if (lockScope) lockObserver.observe(lockScope, { attributes: true, attributeFilter: ['data-screen-locked'] })
  document.addEventListener('visibilitychange', visibilityChanged)
  const shell = ['ssh', 'telnet'].includes(grant.protocol.toLowerCase())
  const mousePaste = (event: MouseEvent) => {
    if (!shell || (event.button !== 1 && event.button !== 2)) return
    event.preventDefault()
    event.stopImmediatePropagation()
    if (event.type === 'mouseup') void clipboard.pasteSystem()
  }
  const focus = () => {
    if (acceptsInput()) input.focus({ preventScroll: true })
  }
  const timeout = () => {
    clearTimeout(timer)
    timer = setTimeout(() => finish('远端长时间未响应，连接已关闭'), 60_000)
  }
  parser.oninstruction = (opcode, args) => {
    if (!opcode) {
      if (!tunnel.uuid && args.length === 1) {
        tunnel.setUUID(args[0])
        tunnel.setState(1)
        report('正在等待首帧…')
        resize()
      }
    } else if (tunnel.isConnected()) tunnel.oninstruction?.(opcode, args)
  }
  tunnel.connect = () => {
    socket = new WebSocket(url, 'guacamole')
    socket.binaryType = 'arraybuffer'
    timeout()
    socket.onopen = () => {
      if (closed) return
      report('通道已建立，正在协商协议…')
      const initial = dimensions()
      lastSize = initial
      socket?.send(
        JSON.stringify({
          type: 'hello',
          sessionId: grant.sessionId,
          connectionToken: grant.connectionToken,
          ...initial
        })
      )
    }
    socket.onmessage = event => {
      if (closed) return
      try {
        timeout()
        parser.receive(
          typeof event.data === 'string' ? event.data : decoder.decode(event.data as ArrayBuffer, { stream: true })
        )
      } catch {
        finish('远程通道返回了无法读取的数据')
      }
    }
    socket.onclose = event => finish(event.reason || '远端已关闭连接')
    socket.onerror = () => finish('远程通道连接失败')
  }
  tunnel.sendMessage = (...args) => {
    if (closed || !tunnel.isConnected() || socket?.readyState !== WebSocket.OPEN) return
    socket.send(encodeInstruction(args))
    // Guacamole 在 display.flush 完成后才发送 sync，协议就绪时画布可能仍为空。
    if (!firstFrame && args[0] === 'sync' && display.getWidth() > 0 && display.getHeight() > 0) {
      firstFrame = true
      resize()
      connectionChanged?.(true)
      report('已连接')
    }
  }
  tunnel.disconnect = dispose
  display.onresize = fit
  client.onerror = status => finish(status.message || '远端报告连接错误')
  client.onrequired = () => finish('目标设备缺少可用的登录凭据')
  keyboard.onkeydown = key => {
    if (acceptsInput()) {
      pressedKeys.add(key)
      client.sendKeyEvent(1, key)
    }
    return false
  }
  keyboard.onkeyup = key => {
    if (pressedKeys.delete(key)) client.sendKeyEvent(0, key)
  }
  mouse.onEach(['mousedown', 'mouseup', 'mousemove', 'mousewheel'], ({ state }) => {
    if (resettingPointer || !acceptsInput()) return
    heldPointer =
      state.left || state.middle || state.right || state.up || state.down ? { x: state.x, y: state.y } : undefined
    client.sendMouseState(state, true)
  })
  input.addEventListener('blur', releaseKeys)
  window.addEventListener('blur', releaseKeys)
  for (const name of ['mousedown', 'mouseup', 'auxclick', 'contextmenu'] as const)
    screen.addEventListener(name, mousePaste, true)
  screen.addEventListener('pointerdown', focus)
  screen.onmousedown = e => {
    e.preventDefault()
    focus()
  }
  observer.observe(host)
  signal.addEventListener('abort', dispose, { once: true })
  try {
    client.connect()
  } catch (error) {
    dispose()
    throw error
  }
  return { dispose, releaseKeys, clipboard, focus, viewport, quality, combination }
}
