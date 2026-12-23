import { useCallback, useEffect, useRef, useState } from 'react'

import { getImageCaptcha } from '@/lib/api/captcha'

import type { CaptchaResp } from '@/lib/api/types'

export function useCaptcha(load = getImageCaptcha) {
  const [captcha, setCaptcha] = useState<CaptchaResp | null>(null)
  const [isExpired, setIsExpired] = useState(false)
  const [isLoading, setIsLoading] = useState(false)

  const latest = useRef(0)

  const refresh = useCallback(async () => {
    const attempt = ++latest.current
    setIsLoading(true)

    try {
      const payload = await load()
      if (attempt !== latest.current) return
      setCaptcha(payload)
      setIsExpired(false)
    } catch {
      // 取码失败时保留重试入口。
      if (attempt !== latest.current) return
      setCaptcha(null)
      setIsExpired(false)
    } finally {
      if (attempt === latest.current) setIsLoading(false)
    }
  }, [load])

  useEffect(() => {
    void refresh()
    return () => {
      latest.current += 1
    }
  }, [refresh])

  useEffect(() => {
    const expireTime = captcha?.expireTime

    if (!expireTime) {
      return
    }

    const remaining = expireTime - Date.now()
    if (remaining <= 0) {
      setIsExpired(true)
      return
    }

    const timer = setTimeout(() => setIsExpired(true), remaining)
    return () => clearTimeout(timer)
  }, [captcha?.expireTime])

  return {
    captcha,
    ready: captcha !== null && !isLoading && (!captcha.isEnabled || (!!captcha.uuid && !isExpired)),
    isEnabled: captcha?.isEnabled ?? true,
    /** True once the captcha TTL has elapsed; the image can no longer be used. */
    isExpired: captcha !== null && isExpired,
    isLoading,
    refresh
  }
}
