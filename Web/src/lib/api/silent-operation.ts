import type { OpTokenScopes } from '@/security/op-token-scopes'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'

/** 为本次写操作单独申请票据；身份在等待期间变化时丢弃票据。 */
export async function silentOperationToken(
  scope:
    | (typeof OpTokenScopes)[
        | 'assetsNodeCreate'
        | 'assetsNodeUpdate'
        | 'assetsNodeDelete'
        | 'assetsDeviceCreate'
        | 'assetCapabilityIssue'
        | 'assetsDeviceBatchDelete'
        | 'assetsDeviceUpdate'
        | 'assetsDeviceMonitoringUpdate'
        | 'usageInvitationCreate'
        | 'usageInvitationStatusUpdate'
        | 'usageUserWrite'
        | 'usageUserPasswordReset'
        | 'usageUserDelete'
        | 'usageUserStatusUpdate'
        | 'usageRoleDelete'
        | 'usageRoleWrite'
        | 'usageUserGroupDelete'
        | 'usageUserGroupWrite'
        | 'assetsCredentialCreate'
        | 'assetsCredentialUpdate'
        | 'assetsCredentialDelete'
        | 'systemSettingsWrite'
        | 'storageConfigWrite'
        | 'snmpConfigWrite'
        | 'snmpTriggerRuleWrite'
        | 'snmpTriggerRuleDelete'
        | 'snmpActionRuleWrite'
        | 'snmpActionRuleDelete'
        | 'snmpActionDispatchReplay'
        | 'idclScriptWrite'
        | 'idclScriptDelete'
        | 'idclScriptTest'
        | 'assetsGroupWrite'
        | 'assetsPlatformWrite'
        | 'userCenterPasswordChange'
        | 'userCenterProfileUpdate']
    | `platform.iam.edit:${string}:${'users' | 'roles'}:${string}`
    | `remote.recording.playback:${string}`
    | 'asset.transfer.request'
    | `asset.capability.${'approve' | 'close'}:${string}`
    | `asset.transfer.review:${string}:${'manager' | 'admin'}:${boolean}`
    | `asset.transfer.execute:${string}`
    | `remote.recording.audit.${'view' | 'copy' | 'download'}:${string}`,
  session: string | null,
  signal?: AbortSignal
) {
  if (!session || getSessionId() !== session) throw new Error('登录身份已变更')
  const { authorizationToken } = await http.post<{ authorizationToken: string }>(
    '/auth/authorize',
    {
      scope,
      authMode: 'silent'
    },
    { silent: true, signal }
  )
  if (!authorizationToken || session !== getSessionId()) throw new Error('本次操作授权已失效')
  return authorizationToken
}
