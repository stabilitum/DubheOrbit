import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { utils, write } from 'xlsx'
import { clearSession, setSession } from '@/lib/auth-session'
import { parseUserImport, importUsers } from '@/lib/api/user-workbook'
import { listDirectoryUsers, createDirectoryUser, userCreationChoices } from '@/lib/api/user-directory'
import { getPlatformDepartmentTree } from '@/lib/api/dept'
import { changeEntry, entries, platformIamOptions } from '@/lib/api/platform-iam'

vi.mock('@/lib/api/user-directory', () => ({
  listDirectoryUsers: vi.fn(),
  createDirectoryUser: vi.fn(),
  userCreationChoices: vi.fn(),
  getDirectoryUser: vi.fn(),
  assignDirectoryRoles: vi.fn(),
  saveDirectoryUserContacts: vi.fn()
}))
vi.mock('@/lib/api/dept', async importOriginal => ({
  ...(await importOriginal<typeof import('@/lib/api/dept')>()),
  getPlatformDepartmentTree: vi.fn()
}))
vi.mock('@/lib/api/platform-iam', async importOriginal => ({
  ...(await importOriginal<typeof import('@/lib/api/platform-iam')>()),
  changeEntry: vi.fn(),
  entries: vi.fn(),
  platformIamOptions: vi.fn()
}))
const scope = { session: '导入测试' }
const signal = new AbortController().signal
const columns = ['用户名', '昵称', '初始密码', '部门ID', '角色ID（逗号分隔）', '邮箱', '手机号码']
const names = ['用户名', '昵称', '初始密码', '部门名称', '角色名称（逗号分隔）', '邮箱', '手机号码']
function file(rows: string[][], header = columns) {
  const book = utils.book_new()
  utils.book_append_sheet(book, utils.aoa_to_sheet([header, ...rows]), '用户')
  const buffer = write(book, { type: 'array', bookType: 'xlsx' })
  return { size: buffer.byteLength, arrayBuffer: async () => buffer } as File
}
beforeEach(() => {
  vi.stubGlobal('window', new EventTarget())
  setSession(scope.session)
  vi.mocked(listDirectoryUsers).mockResolvedValue({ list: [], total: 0 })
})
afterEach(() => {
  clearSession()
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

describe('用户工作簿', () => {
  it('从 Excel 解析字符串，创建时保留前导零并拆分角色', async () => {
    const preview = await parseUserImport(scope, file([['001', '甲', 'Example924', 'd', 'r1，r2', '', '']]), signal)
    expect(preview.validRows).toBe(1)
    await importUsers(scope, preview, [1, 1, 1], true, '', signal)
    expect(createDirectoryUser).toHaveBeenCalledWith(
      expect.objectContaining({ username: '001', roleIds: ['r1', 'r2'] }),
      scope.session
    )
    expect(userCreationChoices).not.toHaveBeenCalled()
  })
  it('分页解析可分配的部门与角色，重名时允许用 ID 指定', async () => {
    vi.mocked(userCreationChoices).mockImplementation(async (kind, group, _keyword, page) => {
      if (kind === 'role') {
        expect(group).toBe('d2')
        return { more: false, list: [{ id: 'r2', name: '值班', kind }] }
      }
      return { more: page === 1, list: [{ id: 'd' + page, name: '运维', kind: 'group' }] }
    })
    const row = ['user', '', 'Example924', '运维', '值班，r2', '', '']
    await expect(parseUserImport(scope, file([row], names), signal)).rejects.toThrow('部门名称重复')
    row[3] = 'd2'
    const preview = await parseUserImport(scope, file([row], names), signal)
    await importUsers(scope, preview, [1, 1, 1], true, '', signal)
    expect(createDirectoryUser).toHaveBeenCalledWith(
      expect.objectContaining({ groupId: 'd2', roleIds: ['r2'] }),
      scope.session
    )
  })
  it('平台名称模板只取所选客户的部门和该部门的可分配角色', async () => {
    const customer = { code: 'customer', name: '客户', sessionEpoch: 'epoch', isSystem: false, enabled: true }
    const platform = { ...scope, customer }
    vi.mocked(entries).mockResolvedValue({ total: 0, list: [] })
    vi.mocked(getPlatformDepartmentTree).mockResolvedValue([
      { id: 'd', name: '支持部', parentId: null, status: 1, sort: 0, isSystem: false, description: null }
    ])
    const role = {
      id: 'r',
      code: 'r',
      name: '值班',
      status: true,
      editable: true,
      assignable: true,
      protected: false,
      revision: 1,
      groupId: 'other',
      keys: [],
      description: null,
      email: null,
      phone: null
    }
    vi.mocked(platformIamOptions).mockResolvedValue([role])
    const upload = file([['user', '', 'Example924', '支持部', '值班', '', '']], names)
    await expect(parseUserImport(platform, upload, signal)).rejects.toThrow('角色不在可分配范围')
    expect(changeEntry).not.toHaveBeenCalled()
    vi.mocked(platformIamOptions).mockResolvedValue([role, { ...role, id: 'local', groupId: 'd' }])
    const preview = await parseUserImport(platform, upload, signal)
    expect(preview.rows[0].row).toMatchObject({ groupId: 'd', roleIds: ['local'] })
    expect(getPlatformDepartmentTree).toHaveBeenCalledWith(customer.code, signal)
    expect(platformIamOptions).toHaveBeenCalledWith(customer.code, 'roles', signal)
    expect(userCreationChoices).not.toHaveBeenCalled()
  })
  it('失效会话不能提交已预览的账号', async () => {
    const preview = await parseUserImport(scope, file([['新用户', '', 'Example924', 'd', '', '', '']]), signal)
    clearSession()
    await expect(importUsers(scope, preview, [1, 1, 1], true, '', signal)).rejects.toThrow()
    expect(createDirectoryUser).not.toHaveBeenCalled()
  })
  it('文件内重复行在写入前拒绝', async () => {
    const row = ['甲', '', 'Example924', 'd', '', '', '']
    await expect(parseUserImport(scope, file([row, row]), signal)).rejects.toThrow('重复')
    expect(createDirectoryUser).not.toHaveBeenCalled()
  })
  it('停止导入先检查整批，前面的新账号不会写入', async () => {
    vi.mocked(listDirectoryUsers).mockResolvedValue({
      list: [
        {
          id: 'u',
          username: '已存在',
          nickname: '',
          email: null,
          phone: null,
          groupId: 'd',
          groups: ['部门'],
          status: true,
          canReadDetail: true
        }
      ],
      total: 1
    })
    const preview = await parseUserImport(
      scope,
      file([
        ['新用户', '', 'Example924', 'd', '', '', ''],
        ['已存在', '', '', 'd', '', '', '']
      ]),
      signal
    )
    expect(preview.duplicateUserRows).toBe(1)
    await expect(importUsers(scope, preview, [3, 1, 1], true, '', signal)).rejects.toThrow('停止导入')
    expect(createDirectoryUser).not.toHaveBeenCalled()
  })
})
