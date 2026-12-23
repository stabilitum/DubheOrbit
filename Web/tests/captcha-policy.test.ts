import { describe, expect, it } from 'vitest'

import { captchaError, captchaInputProps, challengeLength } from '@/lib/captcha-policy'

describe('每张验证码独立下发输入约束', () => {
  it.each([4, 5, 6, 7, 8])('输入长度跟随 %i 位挑战', length => {
    const code = 'A1bcD234'.slice(0, length)
    const props = captchaInputProps(challengeLength(length))
    expect(props.maxLength).toBe(length)
    expect(captchaError(code, length)).toBeUndefined()
    for (const invalid of [undefined, '', code.slice(1), code + '9', '汉' + code.slice(1)]) {
      expect(captchaError(invalid, length)).toBeTruthy()
      expect(new RegExp(`^(?:${props.pattern})$`).test(invalid ?? '')).toBe(false)
    }
  })
  it.each([undefined, null, '5', 3, 9, 4.5, NaN])('拒绝非法长度 %s', length => {
    expect(() => challengeLength(length)).toThrow()
  })
})
