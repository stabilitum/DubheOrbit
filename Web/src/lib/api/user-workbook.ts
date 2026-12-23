import { getSessionId } from '@/lib/auth-session'
import { acceptsPassword } from '@/lib/password-policy'
import { flattenDepts, getPlatformDepartmentTree } from './dept'
import { roleForDepartment, changeEntry, entries, platformIamOptions, type Customer } from './platform-iam'
import {
  assignDirectoryRoles,
  createDirectoryUser,
  getDirectoryUser,
  listDirectoryUsers,
  saveDirectoryUserContacts,
  userCreationChoices,
  type GrantChoice
} from './user-directory'
import type { PageResp } from './types'
import type { UserImportPolicy } from './user'

export interface WorkbookScope {
  session: string
  customer?: Customer
}
export interface UserFilters {
  keyword?: string
  groupId?: string
  status?: boolean
}
interface RecordRow {
  id: string
  username: string
  nickname: string
  groupId: string
  email: string
  phone: string
  status: boolean
  editable: boolean
  revision: number
  keys: string[]
}
interface InputRow {
  username: string
  nickname: string
  password: string
  groupId: string
  roleIds: string[]
  email: string
  phone: string
}
const columns = ['用户名', '昵称', '初始密码', '部门名称', '角色名称（逗号分隔）', '邮箱', '手机号码']
const idColumns = ['用户名', '昵称', '初始密码', '部门ID', '角色ID（逗号分隔）', '邮箱', '手机号码']
type MatchField = 'username' | 'email' | 'phone'
const fields: MatchField[] = ['username', 'email', 'phone']

function check(scope: WorkbookScope, signal: AbortSignal) {
  signal.throwIfAborted()
  if (getSessionId() !== scope.session) throw new Error('登录身份已变更，请重新打开用户管理')
}
async function pageUsers(
  scope: WorkbookScope,
  page: number,
  signal: AbortSignal,
  filters: UserFilters
): Promise<PageResp<RecordRow>> {
  check(scope, signal)
  if (scope.customer) {
    const result = await entries(scope.customer.code, 'users', filters.keyword ?? '', page, 100, signal, filters.status)
    return {
      total: result.total,
      list: result.list.map(r => ({
        ...r,
        username: r.code,
        nickname: r.name,
        groupId: r.groupId ?? '',
        email: r.email ?? '',
        phone: r.phone ?? '',
        editable: r.editable && !r.protected
      }))
    }
  }
  const result = await listDirectoryUsers(
    { keyword: filters.keyword ?? '', groupId: filters.groupId, status: filters.status, page, pageSize: 100 },
    signal
  )
  return {
    total: result.total,
    list: result.list.map(r => ({
      ...r,
      nickname: r.nickname ?? '',
      groupId: r.groupId ?? '',
      email: r.email ?? '',
      phone: r.phone ?? '',
      editable: Boolean(r.editable),
      revision: 0,
      keys: []
    }))
  }
}

async function directory(scope: WorkbookScope, signal: AbortSignal, filters: UserFilters = {}) {
  const rows: RecordRow[] = []
  for (let page = 1; ; page++) {
    const response = await pageUsers(scope, page, signal, filters)
    rows.push(...response.list)
    if (!response.list.length || page * 100 >= response.total) break
  }
  check(scope, signal)
  return rows
}

async function tenantChoices(kind: 'group' | 'role', groupId: string | undefined, signal: AbortSignal) {
  const choices: GrantChoice[] = []
  for (let page = 1; ; page++) {
    const batch = await userCreationChoices(kind, groupId, '', page, signal)
    choices.push(...batch.list)
    if (!batch.more || !batch.list.length) return choices
  }
}

function choiceIndex(choices: { id: string | number; name: string }[]) {
  const ids = new Set<string>()
  const names = new Map<string, string | null>()
  for (const choice of choices) {
    const id = String(choice.id)
    ids.add(id)
    if (!names.has(choice.name)) names.set(choice.name, id)
    else if (names.get(choice.name) !== id) names.set(choice.name, null)
  }
  return (value: string, line: number, label: string) => {
    if (ids.has(value)) return value
    const id = names.get(value)
    if (id === null) throw new Error(`第 ${line} 行的${label}名称重复，请填写 ID`)
    if (id === undefined) throw new Error(`第 ${line} 行的${label}不在可分配范围`)
    return id
  }
}

async function resolveAssignments(scope: WorkbookScope, rows: InputRow[], signal: AbortSignal) {
  const customer = scope.customer
  const tree = customer ? await getPlatformDepartmentTree(customer.code, signal) : undefined
  const groups = tree ? flattenDepts(tree) : await tenantChoices('group', undefined, signal)
  const groupIdFor = choiceIndex(groups)
  const customerRoles =
    customer && rows.some(row => row.roleIds.length) ? await platformIamOptions(customer.code, 'roles', signal) : null
  const roleIndexes = new Map<string, ReturnType<typeof choiceIndex>>()
  for (const [index, row] of rows.entries()) {
    check(scope, signal)
    const line = index + 2
    row.groupId = groupIdFor(row.groupId, line, '部门')
    if (!row.roleIds.length) continue
    let roleIdFor = roleIndexes.get(row.groupId)
    if (!roleIdFor) {
      const roles = customerRoles
        ? customerRoles.filter(role => roleForDepartment(role, row.groupId, tree))
        : await tenantChoices('role', row.groupId, signal)
      roleIdFor = choiceIndex(roles)
      roleIndexes.set(row.groupId, roleIdFor)
    }
    row.roleIds = [...new Set(row.roleIds.map(value => roleIdFor(value, line, '角色')))]
  }
}

async function download(rows: string[][], name: string) {
  const excel = await import('xlsx')
  const book = excel.utils.book_new()
  const sheet = excel.utils.aoa_to_sheet(rows)
  sheet['!cols'] = rows[0].map(() => ({ wch: 24 }))
  excel.utils.book_append_sheet(book, sheet, '用户')
  excel.writeFileXLSX(book, name)
}
export const downloadUserImportTemplate = () => download([columns], '用户导入模板.xlsx')
export async function exportDirectoryUsers(scope: WorkbookScope, signal: AbortSignal, filters?: UserFilters) {
  const rows = await directory(scope, signal, filters)
  await download(
    [
      ['用户名', '昵称', '部门ID', '邮箱', '手机号码', '状态'],
      ...rows.map(r => [r.username, r.nickname, r.groupId, r.email, r.phone, r.status ? '启用' : '停用'])
    ],
    '用户列表.xlsx'
  )
}

export async function parseUserImport(scope: WorkbookScope, file: File, signal: AbortSignal) {
  if (file.size > 5 * 1024 * 1024) throw new Error('请选择 5 MiB 以内的工作簿')
  const excel = await import('xlsx')
  const book = excel.read(await file.arrayBuffer(), { sheets: 0, sheetRows: 1002, cellFormula: true })
  const sheet = book.Sheets[book.SheetNames[0]]
  if (!sheet || !sheet['!ref']) throw new Error('工作簿没有数据')
  const range = excel.utils.decode_range(String(sheet['!fullref'] ?? sheet['!ref']))
  if (range.e.r > 1000 || range.e.c >= columns.length) throw new Error('每次最多导入 1000 行，请使用导入模板')
  if (Object.values(sheet).some(cell => cell && typeof cell === 'object' && 'f' in cell))
    throw new Error('导入表中请使用值并移除公式')
  const [header, ...data] = excel.utils.sheet_to_json<string[]>(sheet, {
    header: 1,
    raw: false,
    blankrows: false,
    defval: ''
  })
  const byId = idColumns.every((v, i) => v === header?.[i])
  if (!byId && !columns.every((v, i) => v === header?.[i])) throw new Error('表头与导入模板不符')
  if (!data.length) throw new Error('工作簿没有用户数据')
  const current = await directory(scope, signal)
  const byName = new Map(current.map(r => [r.username, r]))
  const seen = fields.map(() => new Set<string>())
  const existing = fields.map(f => new Set(current.map(r => r[f]).filter(Boolean)))
  const rows = data.map((v, i) => {
    const [username, nickname, password, groupId, roles, email, phone] = columns.map((_, k) =>
      k === 2 ? (v[k] ?? '') : (v[k] ?? '').trim()
    )
    const roleIds = [...new Set(roles.split(/\s*[,，]\s*/).filter(Boolean))]
    const row: InputRow = { username, nickname, password, groupId, roleIds, email, phone }
    if (
      !username ||
      !groupId ||
      (!byName.has(username) && !acceptsPassword(password)) ||
      (phone && !/^1[3-9][0-9]{9}$/.test(phone)) ||
      (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    )
      throw new Error(`第 ${i + 2} 行的账号、部门、联系方式或新账号初始密码无效`)
    const collisions = fields.map((f, k) => {
      if (row[f] && seen[k].has(row[f]))
        throw new Error(`文件第 ${i + 2} 行存在重复的${['用户名', '邮箱', '手机号码'][k]}`)
      seen[k].add(row[f])
      return Boolean(row[f] && existing[k].has(row[f]))
    })
    return { row, old: byName.get(username), collisions }
  })
  if (!byId) {
    const users = rows.map(item => item.row)
    await resolveAssignments(scope, users, signal)
  }
  check(scope, signal)
  return {
    rows,
    totalRows: rows.length,
    validRows: rows.length,
    duplicateUserRows: rows.filter(r => r.collisions[0]).length,
    duplicateEmailRows: rows.filter(r => r.collisions[1]).length,
    duplicatePhoneRows: rows.filter(r => r.collisions[2]).length
  }
}
export type Preview = Awaited<ReturnType<typeof parseUserImport>>
export async function importUsers(
  scope: WorkbookScope,
  preview: Preview,
  policies: UserImportPolicy[],
  enabled: boolean,
  reason: string,
  signal: AbortSignal
) {
  check(scope, signal)
  if (preview.rows.some(r => r.collisions.some((c, i) => c && policies[i] === 3)))
    throw new Error('发现重复数据，已按策略停止导入')
  let insertRows = 0,
    updateRows = 0
  for (const [index, { row, old, collisions }] of preview.rows.entries()) {
    if (collisions.some((c, i) => c && policies[i] === 1)) continue
    const { roleIds } = row
    try {
      check(scope, signal)
      if (old && (!old.editable || old.groupId !== row.groupId)) throw new Error('账号受保护或所属部门不一致')
      if (scope.customer) {
        const customer = scope.customer
        const properties = { name: row.nickname, email: row.email || null, phone: row.phone || null }
        if (!old) {
          await changeEntry(
            customer,
            'users',
            null,
            'create',
            {
              ...properties,
              type: 'createUser',
              code: row.username,
              password: row.password,
              groupId: row.groupId,
              roleIds,
              enabled
            },
            reason,
            scope.session,
            signal
          )
        } else {
          const keys =
            roleIds.length && [...roleIds].sort().join() !== [...old.keys].sort().join() ? roleIds : undefined
          await changeEntry(
            customer,
            'users',
            old,
            'import',
            { type: 'importUser', ...properties, keys },
            reason,
            scope.session,
            signal
          )
        }
      } else if (!old) {
        await createDirectoryUser(
          {
            username: row.username,
            nickname: row.nickname,
            password: row.password,
            email: row.email,
            phone: row.phone,
            groupId: row.groupId,
            enabled,
            roleIds
          },
          scope.session
        )
      } else {
        const detail = await getDirectoryUser(old.id, signal)
        if (!detail.editable) throw new Error('账号不在可编辑范围')
        if (roleIds.length && !detail.roleAssignment) throw new Error('角色不可委派')
        const profile = {
          before: { email: old.email, phone: old.phone, nickname: old.nickname },
          after: { email: row.email, phone: row.phone, nickname: row.nickname }
        }
        const before = detail.roleAssignment?.roles.map(r => r.id) ?? []
        if (roleIds.length && [...before].sort().join() !== [...roleIds].sort().join()) {
          await assignDirectoryRoles(old.id, scope.session, row.groupId, before, roleIds, profile)
        } else {
          await saveDirectoryUserContacts(old.id, profile.before, profile.after, scope.session)
        }
      }
      if (old) updateRows++
      else insertRows++
    } catch (error) {
      throw new Error(
        `第 ${index + 2} 行失败，已新增 ${insertRows} 条、修改 ${updateRows} 条。请核对当前行后重新上传。 ${error instanceof Error ? error.message : ''}`
      )
    }
  }
  return { insertRows, updateRows }
}
