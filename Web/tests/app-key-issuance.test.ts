import { beforeEach, expect, it, vi } from 'vitest'
import { createApp, resetAppSecret } from '@/lib/api/app'

const http = vi.hoisted(() => ({ post: vi.fn(), patch: vi.fn(), get: vi.fn() }))
vi.mock('@/lib/http', () => ({ http }))
beforeEach(() => {
  vi.resetAllMocks()
})

it('只接受写操作返回的密钥，失败后不查询或重新发送轮换', async () => {
  http.post.mockResolvedValueOnce({ id: 'demo', accessKey: 'ak', secretKey: 'sk' })
  await expect(createApp({ name: '验收应用', opToken: 'test-ticket' })).rejects.toThrow('没有收到新密钥')
  http.patch.mockResolvedValueOnce({ accessKey: 'demo' })
  await expect(resetAppSecret('demo', 'test-ticket')).rejects.toThrow('没有收到新密钥')
  expect(http.post).toHaveBeenCalledTimes(1)
  expect(http.patch).toHaveBeenCalledTimes(1)
  expect(http.get).not.toHaveBeenCalled()
})
