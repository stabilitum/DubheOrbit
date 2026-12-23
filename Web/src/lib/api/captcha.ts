import { challengeLength } from '@/lib/captcha-policy'
import { ApiError, http } from '@/lib/http'

import type { CaptchaResp } from './types'

export function getImageCaptcha() {
  return fetchCaptcha('/auth/captcha')
}

export function getVerificationCaptcha() {
  return fetchCaptcha('/auth/captcha?reauthenticate=true', true)
}

export function getRegistrationCaptcha() {
  return fetchCaptcha('/auth/register-captcha')
}

async function fetchCaptcha(path: string, required = false): Promise<CaptchaResp> {
  try {
    const result = await http.get<{ id: string; image: string; expiresAt: number; length: number }>(path, {
      skipAuthRefresh: true,
      silent: true
    })
    return {
      img: result.image,
      uuid: result.id,
      expireTime: result.expiresAt,
      length: challengeLength(result.length),
      isEnabled: true
    }
  } catch (error) {
    if (!required && error instanceof ApiError && error.status === 501) return { img: '', uuid: '', isEnabled: false }
    throw error
  }
}
