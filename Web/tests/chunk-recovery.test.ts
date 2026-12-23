import { describe, expect, it, vi } from 'vitest'
import { recoverFromChunkLoadError } from '@/lib/chunk-recovery'

const loadFailure = new TypeError('Failed to fetch dynamically imported module')
describe('分片重载', () => {
  it('同一标签连续两次失败只自动重载一次，普通业务错误不重载', () => {
    let value: string | null = null
    const host = {
      sessionStorage: {
        getItem: () => value,
        setItem: (_: string, x: string) => {
          value = x
        }
      },
      location: { reload: vi.fn() }
    }
    expect(recoverFromChunkLoadError(new Error('请求失败'), host, 90000)).toBe(false)
    expect(recoverFromChunkLoadError(loadFailure, host, 90000)).toBe(true)
    expect(recoverFromChunkLoadError(loadFailure, host, 90010)).toBe(false)
    expect(host.location.reload).toHaveBeenCalledOnce()
  })
  it('浏览器拒绝写入恢复标记时不循环刷新', () => {
    const host = {
      sessionStorage: {
        getItem: () => null,
        setItem: () => {
          throw new Error('不可用')
        }
      },
      location: { reload: vi.fn() }
    }
    expect(recoverFromChunkLoadError(loadFailure, host)).toBe(false)
    expect(host.location.reload).not.toHaveBeenCalled()
  })
})
