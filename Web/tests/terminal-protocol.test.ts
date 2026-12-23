import { describe, expect, it } from 'vitest'

import { DAEMON_WEBSOCKET_PATH, encodeInstruction, readTerminalGrant, terminalEndpoint } from '@/lib/terminal-protocol'

const grant = {
  device: { id: 'd1', name: '服务器', host: 'private.test' },
  protocol: 'RDP',
  connectionToken: 'single-use',
  websocketPath: DAEMON_WEBSOCKET_PATH,
  sessionId: 'rs-12345678-1234-4321-a123-123456789abc'
}

describe('远程会话握手', () => {
  it('固定同源入口且不携带授权参数', () => {
    expect(terminalEndpoint(grant.websocketPath, 'https://adms.test:8080')).toBe('wss://adms.test:8080/ws/connection')
    for (const path of ['//elsewhere.test/ws/connection', '/ws/base-connection', '/ws/connection?token=abc']) {
      expect(() => terminalEndpoint(path, 'https://adms.test')).toThrow()
    }
    expect(() => terminalEndpoint(grant.websocketPath, 'http://adms.test')).toThrow()
    expect(terminalEndpoint(grant.websocketPath, 'http://localhost:9876')).toBe('ws://localhost:9876/ws/connection')
  })

  it('只有绑定当前设备和协议的完整授权才能绑定画布', () => {
    const result = readTerminalGrant(grant, 'd1', 'rdp')
    expect(result.device).toEqual({ id: 'd1', name: '服务器' })
    for (const value of [
      null,
      {},
      { ...grant, protocol: 1 },
      { ...grant, sessionId: '../device' },
      { ...grant, websocketPath: '/ws/replacement' },
      { ...grant, connectionToken: '' }
    ]) {
      expect(() => readTerminalGrant(value, 'd1', 'rdp')).toThrow()
    }
    expect(() => readTerminalGrant(grant, 'd2', 'rdp')).toThrow()
    expect(() => readTerminalGrant(grant, 'd1', 'ssh')).toThrow()
  })

  it('指令长度按码点计算，数据中的分隔符不会截断元素', () => {
    expect(encodeInstruction(['test', '𐍈,;好', '', 0])).toBe('4.test,4.𐍈,;好,0.,1.0;')
  })
})
