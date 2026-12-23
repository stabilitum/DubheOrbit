import { useEffect } from 'react'
import { isChunkLoadError, recoverFromChunkLoadError } from '@/lib/chunk-recovery'
import { type ErrorComponentProps, Link } from '@tanstack/react-router'

import { TriangleAlert } from 'lucide-react'

import { Button } from '@/components/ui/button'

import { StatusPage } from './status-page'
import { HOME_PATH } from '@/navigation/route-titles'

export function RootError({ error, reset }: ErrorComponentProps) {
  useEffect(() => {
    recoverFromChunkLoadError(error)
  }, [error])
  const chunkFailed = isChunkLoadError(error)
  return (
    <StatusPage
      icon={TriangleAlert}
      iconClassName="text-destructive"
      title="页面出错了"
      description={
        chunkFailed ? '页面资源不可用，请检查网络后重新加载。' : '加载页面时发生意外错误，请重试或返回首页。'
      }
      actions={
        <>
          <Button onClick={chunkFailed ? () => window.location.reload() : reset}>
            {chunkFailed ? '重新加载' : '重试'}
          </Button>
          <Button nativeButton={false} variant="outline" render={<Link to={HOME_PATH} replace />}>
            返回首页
          </Button>
        </>
      }
    >
      {import.meta.env.DEV ? (
        <p className="text-sm wrap-break-word text-destructive">
          {error instanceof Error ? error.message : String(error)}
        </p>
      ) : null}
    </StatusPage>
  )
}
