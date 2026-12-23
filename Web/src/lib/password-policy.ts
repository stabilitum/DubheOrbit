export const passwordRequirement = '密码须包含字母和数字，长度为 8 至 256 字节，不含控制字符'

/** 对齐 RDaemon 的 UTF-8 字节限制、Unicode 字母及 ASCII 数字判定。 */
export function acceptsPassword(value: string) {
  const length = new TextEncoder().encode(value).length
  return length >= 8 && length <= 256 && /\p{Alphabetic}/u.test(value) && /[0-9]/.test(value) && !/\p{Cc}/u.test(value)
}
