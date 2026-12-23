import { bindTabsToSession } from '@/stores/tabs'
import type { UserInfoResp } from './api/types'

import { removeScreenLock } from './screen-lock'
import { queryClient } from './query-client'

// 这是服务端返回的会话摘要，只用于识别视图切换，不能用来认证请求。
const KEY = 'adms.session-view.v1'
let sessionId: string | null = null
let generation = 0
let lifetime = new AbortController()

function replaceView(value: string | null, source: 'verified' | 'storage-notification' = 'verified') {
  generation += 1
  const previous = lifetime
  lifetime = new AbortController()
  previous.abort()
  // 其他页的存储通知只使视图失效；同一个 Cookie 再次核验成功后仍应保持本页锁屏。
  if (source === 'verified' && sessionId !== value) removeScreenLock(sessionId)
  bindTabsToSession(value)
  sessionId = value
  queryClient.clear()
}

/** 浏览器存储只用于通知其他标签页。启动时只接受由服务端验证的会话。 */
export async function hydrateSession(probe: () => Promise<UserInfoResp | null>) {
  window.addEventListener('storage', event => {
    if (event.storageArea === window.localStorage && (event.key === KEY || event.key === null)) {
      replaceView(null, 'storage-notification')
      window.location.reload()
    }
  })
  const before = generation
  const verified = await probe()
  if (before !== generation) return
  // 恢复标签页不发布登录/退出事件，否则在途的匿名探测可能抹掉其他页的新身份。
  replaceView(verified?.sessionId ?? null)
  if (verified) queryClient.setQueryData(profileKey(), verified)
}

export const profileKey = () => ['auth', 'profile', sessionId, generation] as const
export const getSessionId = () => sessionId
export const getSessionSignal = () => lifetime.signal
export const getAuthGeneration = () => generation

export function setSession(value: string) {
  replaceView(value)
  try {
    window.localStorage.setItem(KEY, value)
  } catch {
    // 禁用存储时，当前页面仍以 HttpOnly Cookie 登录。
  }
}

export function clearSession() {
  const previous = sessionId
  replaceView(null)
  try {
    if (previous && window.localStorage.getItem(KEY) === previous) window.localStorage.removeItem(KEY)
  } catch {
    // 内存中的身份已清除。
  }
}
