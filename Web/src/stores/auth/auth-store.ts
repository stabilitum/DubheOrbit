import { createStore } from 'zustand/vanilla'

import {
  getUserInfo,
  login as loginRequest,
  logout as logoutRequest,
  register as registerRequest,
  type RegisterParams
} from '@/lib/api/auth'
import type { UserInfoResp } from '@/lib/api/types'
import { clearSession, getSessionId, getAuthGeneration, setSession } from '@/lib/auth-session'

export type AuthStatus = 'anonymous' | 'authenticated'

export type LoginParams = {
  reauthenticate?: boolean
  username: string
  password: string
  captcha?: string
  uuid?: string
  tenantCode: string
}

export type AuthState = {
  status: AuthStatus
  user: UserInfoResp | null
  permissions: string[]
  roles: string[]
  /**
   * True until the profile of a restored session has been fetched, successfully or not.
   *
   * It starts true whenever a token survived a reload, because `user` and `permissions`
   * are empty at that point and callers must not read them as "no permissions".
   */
  isLoadingUser: boolean
  login: (params: LoginParams) => Promise<void>
  register: (params: RegisterParams) => Promise<{ tenantCode: string }>
  logout: () => Promise<boolean>
  clearLocalSession: () => void
  loadUser: () => Promise<void>
}

type LoadState = {
  generation: number
  promise: Promise<void>
}

const anonymousState = (): Pick<AuthState, 'status' | 'user' | 'permissions' | 'roles'> => ({
  status: 'anonymous',
  user: null,
  permissions: [],
  roles: []
})

export const createAuthStore = () => {
  let loadState: LoadState | null = null
  let loadToken = 0

  return createStore<AuthState>()((set, get) => {
    return {
      status: getSessionId() ? 'authenticated' : 'anonymous',
      user: null,
      permissions: [],
      roles: [],
      // A restored token means the profile is still unknown, so a fresh page load must
      // wait for `loadUser` before painting anything that depends on permissions.
      isLoadingUser: getSessionId() !== null,

      login: async ({ username, password, captcha, uuid, tenantCode, reauthenticate }) => {
        const generation = getAuthGeneration()
        const response = await loginRequest({
          reauthenticate,
          tenantCode,
          username,
          password,
          code: captcha ?? '',
          captchaId: uuid || undefined
        })
        if (generation !== getAuthGeneration()) throw new Error('登录身份已变更')
        setSession(response.sessionId)
        set({ ...anonymousState(), isLoadingUser: true })
      },

      register: registerRequest,

      loadUser: () => {
        const expectedSession = getSessionId()
        if (!expectedSession) {
          loadToken += 1
          loadState = null
          set({ ...anonymousState(), isLoadingUser: false })
          return Promise.resolve()
        }

        const generation = getAuthGeneration()

        if (loadState?.generation === generation) {
          return loadState.promise
        }

        const requestToken = ++loadToken
        set({ isLoadingUser: true })

        const promise = getUserInfo(get().user === null)
          .then(user => {
            if (generation !== getAuthGeneration()) {
              return
            }

            if (user.sessionId !== expectedSession) {
              get().clearLocalSession()
              throw new Error('登录身份已变更，请重新登录')
            }

            set({
              user,
              permissions: user.permissions ?? [],
              roles: user.roles ?? [],
              status: 'authenticated'
            })
          })
          .finally(() => {
            if (requestToken !== loadToken) {
              return
            }

            loadState = null
            set({ isLoadingUser: false })
          })

        loadState = { generation, promise }
        return promise
      },

      clearLocalSession: () => {
        clearSession()
        loadToken += 1
        loadState = null
        set({ ...anonymousState(), isLoadingUser: false })
      },

      logout: async () => {
        const generation = getAuthGeneration()
        await logoutRequest()
        if (generation !== getAuthGeneration()) return false
        get().clearLocalSession()
        return true
      }
    }
  })
}
