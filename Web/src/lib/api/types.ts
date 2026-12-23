/** RDaemon 的 JSON 响应；只有 HTTP 成功且 code 为零才表示操作成功。 */
export interface ApiResponse<T> {
  code: number
  message: string
  data: T
}

export interface PageResp<T> {
  list: T[]
  total: number
}

export interface AccountLoginReq {
  reauthenticate?: boolean
  tenantCode: string
  username: string
  password: string
  code: string
  captchaId?: string
}

export interface LoginResp {
  sessionId: string
  expiresAt: number
  cookieName: string
}

export interface CaptchaResp {
  uuid: string
  /** Data URI, for example `data:image/png;base64,...`. */
  img: string
  /** Omitted when the captcha is disabled. */
  expireTime?: number
  length?: number
  isEnabled: boolean
}

export interface UserInfoResp {
  sessionId: string
  bootstrapAdmin?: boolean
  tenantCode?: string | null
  id: string | number
  username: string
  nickname: string
  gender: number
  /** Masked by the backend, for example `c*******@126.com`. */
  email: string
  /** Masked by the backend. */
  phone: string
  avatar: string | null
  description: string
  loginIp?: string | null
  loginTime?: string | null
  pwdResetTime: string
  pwdWarningDays?: number | null
  pwdExpired: boolean
  createTime: string
  registrationDate: string
  deptId: number
  primaryGroupId?: string
  deptName: string
  permissions: string[]
  roles: string[]
  roleNames: string[]
}

export type RouteType = 1 | 2 | 3

/** Menu tree node returned by `GET /auth/user/route`. */
export interface RouteResp {
  id: number
  parentId: number
  title: string
  /** 1: directory, 2: menu, 3: button. */
  type: RouteType
  path: string
  name: string
  component: string
  redirect?: string | null
  icon?: string | null
  isExternal?: boolean
  isCache?: boolean
  isHidden?: boolean
  permission?: string | null
  sort?: number
  children?: RouteResp[]
}
