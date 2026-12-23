import * as React from 'react'

import { useQueryClient } from '@tanstack/react-query'
import { operationAuthorization } from '@/components/platform-verification'
import { getSessionId } from '@/lib/auth-session'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { RotateCcw } from 'lucide-react'

import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogMedia,
  AlertDialogTitle
} from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { toast } from '@/components/ui/toast'
import { reportError } from '@/lib/http'
import { useLastRecord } from '@/hooks/use-last-record'
import { appKeys, disableAppKey, type AppSecretResp, type AppResp, resetAppSecret } from '@/lib/api/app'

import { appLabel } from './app-display'

interface AppResetSecretDialogProps {
  readonly disable?: boolean
  readonly app: AppResp | null
  readonly open: boolean
  readonly onClose: () => void
  readonly onSuccess: (name: string, secret: AppSecretResp) => void
}

export function AppResetSecretDialog({ app, open, onClose, onSuccess, disable = false }: AppResetSecretDialogProps) {
  const session = getSessionId(),
    verification = operationAuthorization(session),
    client = useQueryClient()
  const pending = React.useRef(false)
  const [isResetting, setIsResetting] = React.useState(false)
  const shownApp = useLastRecord(app)
  const shownLabel = appLabel(shownApp)

  const handleReset = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (app === null || pending.current || !verification.ready) {
      return
    }

    pending.current = true
    setIsResetting(true)
    try {
      const opToken = await verification.authorize(
        OpTokenScopes.personalAppKeyPrefix + (disable ? 'disable:' : 'rotate:') + app.id
      )
      if (disable) await disableAppKey(app.id, opToken)
      else {
        const issued = await resetAppSecret(app.id, opToken)
        if (session === getSessionId()) onSuccess(app.name, issued)
      }
      if (session !== getSessionId()) return
      void client.invalidateQueries({ queryKey: appKeys.all })
      toast.add({ title: disable ? '应用密钥已停用' : '重置密钥成功', type: 'success' })
      onClose()
    } catch (error) {
      reportError(error)
    } finally {
      pending.current = false
      setIsResetting(false)
    }
  }

  return (
    <AlertDialog
      open={open}
      onOpenChange={nextOpen => {
        if (!nextOpen && !isResetting) {
          onClose()
        }
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogMedia className="bg-amber-500/10 text-amber-600 dark:text-amber-400">
            <RotateCcw />
          </AlertDialogMedia>
          <AlertDialogTitle>{disable ? '停用应用密钥' : '重置应用密钥'}</AlertDialogTitle>
          <AlertDialogDescription>
            {disable
              ? `停用「${shownLabel}」后，该应用的密钥不可恢复。`
              : shownApp
                ? `确定重置应用「${shownLabel}」的密钥吗？重置后原 Secret Key 将立即作废，使用旧密钥的外部服务将无法正常调用接口。`
                : '重置密钥后，原 Secret Key 将立即作废，使用旧密钥的外部服务将无法正常调用接口。是否确定重置？'}
          </AlertDialogDescription>
        </AlertDialogHeader>

        <form onSubmit={handleReset} className="grid gap-3">
          <AlertDialogFooter>
            <AlertDialogCancel type="button" disabled={isResetting}>
              取消
            </AlertDialogCancel>
            <Button
              type="submit"
              variant="destructive"
              disabled={isResetting || !verification.ready}
              className="bg-amber-600 text-white hover:bg-amber-700 dark:bg-amber-600 dark:hover:bg-amber-700"
            >
              {isResetting ? (
                <>
                  <Spinner />
                  {disable ? '停用中' : '重置中'}
                </>
              ) : disable ? (
                '确认停用'
              ) : (
                '确认重置'
              )}
            </Button>
          </AlertDialogFooter>
        </form>
      </AlertDialogContent>
    </AlertDialog>
  )
}
