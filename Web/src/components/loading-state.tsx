import { useEffect, useState } from 'react'

import { Spinner } from '@/components/ui/spinner'

/** 短请求直接呈现内容，避免加载指示器闪烁。 */
export function LoadingState({ label = '正在加载' }: { label?: string }) {
  const [visible, setVisible] = useState(false)
  useEffect(() => {
    const timer = window.setTimeout(() => setVisible(true), 150)
    return () => window.clearTimeout(timer)
  }, [])
  return (
    <span className="flex min-h-12 items-center justify-center" aria-busy="true">
      {visible && <Spinner aria-label={label} className="size-5 text-muted-foreground" />}
    </span>
  )
}
