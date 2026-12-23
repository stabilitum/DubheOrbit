import { z } from 'zod'

// 只挑可写字段；采集结果、设备归属、操作票据和已托管的密钥不进入编辑草稿。
const item = z.object({
  id: z.string().nullish(),
  name: z.string(),
  key: z.string(),
  snmpOid: z.string(),
  valueType: z.string(),
  delaySeconds: z.number().int(),
  timeoutMs: z.number().int(),
  enabled: z.boolean(),
  preprocessing: z.string().nullish(),
  valueMapJson: z.string().nullish()
})
const settings = z.object({
  enabled: z.boolean(),
  version: z.enum(['v1', 'v2c', 'v3']),
  port: z.number().int(),
  securityLevel: z.string().nullish(),
  securityName: z.string().nullish(),
  authProtocol: z.string().nullish(),
  privProtocol: z.string().nullish(),
  contextName: z.string().nullish(),
  bulkEnabled: z.boolean().nullish(),
  maxRepetitions: z.number().int().nullish(),
  pollIntervalSeconds: z.number().int(),
  timeoutMs: z.number().int(),
  retryCount: z.number().int(),
  trapEnabled: z.boolean(),
  alertEnabled: z.boolean(),
  oidLibraryId: z.string().nullish(),
  items: z.array(item).nullish()
})
export type MonitoringDraft = z.infer<typeof settings> & {
  community?: string
  authPassphrase?: string
  privPassphrase?: string
}
export const newMonitoring: MonitoringDraft = {
  enabled: false,
  version: 'v2c',
  port: 161,
  securityLevel: 'noAuthNoPriv',
  authProtocol: 'none',
  privProtocol: 'none',
  bulkEnabled: true,
  maxRepetitions: 10,
  pollIntervalSeconds: 60,
  timeoutMs: 3000,
  retryCount: 1,
  trapEnabled: true,
  alertEnabled: true,
  items: []
}
export function readMonitoringDraft(raw: unknown): MonitoringDraft {
  const result = settings.safeParse(raw)
  if (!result.success) throw new Error('监控配置不完整，请重新读取后编辑')
  return result.data
}
export function monitoringPayload(draft: MonitoringDraft): MonitoringDraft {
  const config = readMonitoringDraft(draft)
  return {
    ...config,
    bulkEnabled: config.version !== 'v1' && !!config.bulkEnabled,
    community: config.version !== 'v3' && draft.community ? draft.community : undefined,
    authPassphrase:
      config.version === 'v3' &&
      (config.securityLevel === 'authPriv' || config.securityLevel === 'authNoPriv') &&
      draft.authPassphrase
        ? draft.authPassphrase
        : undefined,
    privPassphrase:
      config.version === 'v3' && config.securityLevel === 'authPriv' && draft.privPassphrase
        ? draft.privPassphrase
        : undefined
  }
}
