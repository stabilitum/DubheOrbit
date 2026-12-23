import { expect, it } from 'vitest'
import { monitoringPayload, readMonitoringDraft, newMonitoring } from '@/lib/device-monitoring'

it('读取只保留可写字段、已有项编号和值映射，保留 false 和零', () => {
  const item = {
    id: 'a',
    name: '接口',
    key: 'if',
    snmpOid: '1.3.6',
    valueType: 'text',
    delaySeconds: 0,
    timeoutMs: 1200,
    enabled: false,
    valueMapJson: '{"1":"up"}'
  }
  const draft = readMonitoringDraft({
    ...newMonitoring,
    community: '旧密钥',
    retryCount: 0,
    opToken: '一次性',
    items: [{ ...item, lastRawValue: '读数' }]
  })
  expect(draft).toEqual({ ...newMonitoring, retryCount: 0, items: [item] })
  expect(() => readMonitoringDraft({ enabled: true })).toThrow('不完整')
})
it('版本和安全级别变化后不提交隐藏的密钥，v1 不提交批量采集', () => {
  const secrets = { community: 'c', authPassphrase: 'a', privPassphrase: 'p' }
  expect(monitoringPayload({ ...newMonitoring, version: 'v1', ...secrets })).toMatchObject({
    bulkEnabled: false,
    community: 'c',
    authPassphrase: undefined,
    privPassphrase: undefined
  })
  expect(monitoringPayload({ ...newMonitoring, version: 'v3', securityLevel: null, ...secrets })).toMatchObject({
    community: undefined,
    authPassphrase: undefined,
    privPassphrase: undefined
  })
  expect(monitoringPayload({ ...newMonitoring, version: 'v3', securityLevel: 'authNoPriv', ...secrets })).toMatchObject(
    { community: undefined, authPassphrase: 'a', privPassphrase: undefined }
  )
})
