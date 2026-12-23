import { useEffect, useState } from 'react'

/** 条件挂载时先让 Base UI 注册关闭态，再由受控属性触发入场。 */
export function usePanelOpen(open: boolean | undefined) {
  const [mounted, setMounted] = useState(!open)
  useEffect(() => {
    if (mounted) return
    const frame = requestAnimationFrame(() => setMounted(true))
    return () => cancelAnimationFrame(frame)
  }, [mounted])
  return open && mounted
}
