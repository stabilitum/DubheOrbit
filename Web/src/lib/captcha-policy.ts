/** 后端按挑战下发长度，同一次授权不得复用上一张图片的限制。 */
export function challengeLength(value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 4 || value > 8) {
    throw new Error('验证码配置无效，请刷新重试')
  }
  return value
}

export function captchaInputProps(length?: number) {
  if (length === undefined) return {}
  return { minLength: length, maxLength: length, pattern: `[A-Za-z0-9]{${length}}` }
}

export function captchaError(value: string | undefined, length?: number) {
  if (length === undefined) return '请刷新验证码'
  if (!value || value.length !== length || /[^a-zA-Z0-9]/.test(value)) return `请输入 ${length} 位字母或数字验证码`
  return undefined
}
