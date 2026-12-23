import { beforeEach, describe, expect, it, vi } from 'vitest'
import { appendCidrs, batchGroupPatch, writeAssetGroup } from '@/lib/api/asset-groups'

const state = vi.hoisted(() => ({ session: 'a', post: vi.fn() }))
vi.mock('@/lib/auth-session', () => ({ getSessionId: () => state.session }))
vi.mock('@/lib/http', () => ({ http: { post: state.post } }))
beforeEach(() => {
  state.session = 'a'
  state.post.mockReset()
})

describe('设备分组', () => {
  it('中英文逗号、IPv6 和重复网段', () => {
    expect(appendCidrs(['::/0'], '192.0.2.0/24，::/0,2001:db8::/64')).toEqual(['::/0', '192.0.2.0/24', '2001:db8::/64'])
    expect(() => appendCidrs([], '192.0.2.0/33')).toThrow('有效')
    expect(() =>
      appendCidrs(
        Array.from({ length: 40 }, (_, i) => `10.1.${i}.0/24`),
        '::/0'
      )
    ).toThrow('40')
  })
  it('批量编辑不清空留白的项目，显式关闭可提交', () => {
    expect(batchGroupPatch([], ['::/0'], '  ', 'no')).toEqual({ remove: ['::/0'], autoAssign: false })
    expect(() => batchGroupPatch([], [], '', '')).toThrow('至少')
    expect(() => batchGroupPatch(['::/0'], ['::/0'], '', '')).toThrow('同时')
  })
  it('默认分组受保护，其他分组逐项申请票据', async () => {
    await expect(writeAssetGroup('delete', 'DEFAULT', {}, 'a')).rejects.toThrow('不可删除')
    const ids = ['55907572-a4c0-4576-a18b-c7af67d1166a', '805b70e8-3312-43ca-ba79-fafbe843c511']
    for (const groupId of ids) {
      state.post.mockResolvedValueOnce({ authorizationToken: groupId }).mockResolvedValueOnce(true)
      await writeAssetGroup('update', groupId, { autoAssign: true }, 'a')
      expect(state.post).toHaveBeenLastCalledWith(
        '/my-assets/groups',
        { action: 'update', groupId, autoAssign: true, opToken: groupId },
        { silent: true }
      )
    }
    expect(state.post).toHaveBeenCalledTimes(4)
  })
  it('等待票据时切换身份会停止本次提交', async () => {
    state.post.mockImplementationOnce(() => {
      state.session = 'b'
      return { authorizationToken: '过期身份' }
    })
    await expect(writeAssetGroup('delete', '甲', {}, 'a')).rejects.toThrow('失效')
    expect(state.post).toHaveBeenCalledTimes(1)
  })
})
