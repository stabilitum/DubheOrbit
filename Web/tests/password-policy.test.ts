import { describe, expect, it } from 'vitest'

import { acceptsPassword } from '@/lib/password-policy'

describe('密码按 UTF-8 字节和服务器字符规则校验', () => {
  it.each([
    ['abc1234', false],
    ['abcdefg1', true],
    ['A'.repeat(255) + '1', true],
    ['A'.repeat(256) + '1', false],
    ['字'.repeat(85) + '1', true],
    ['字'.repeat(85) + '12', false],
    ['字'.repeat(5) + '１', false],
    ['abcdef1\u0085', false],
    ['12345678', false]
  ] as const)('用例 %#', (value, accepted) => {
    expect(acceptsPassword(value)).toBe(accepted)
  })
})
