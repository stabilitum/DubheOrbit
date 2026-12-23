import { afterEach, expect, it, vi } from 'vitest'
import { editableCell, tablePreviewSql, watchDatabaseTab } from '@/lib/terminal-database'

it.each([
  ['postgres', 'postgres', 'a.b', 't"x', 'SELECT *\nFROM "a.b"."t""x"\nLIMIT 100'],
  ['mysql', 'mariadb', 's', 't`x', 'SELECT *\nFROM `s`.`t``x`\nLIMIT 100'],
  ['sqlserver', 'sqlserver', 's', 't]x', 'SELECT TOP 100 *\nFROM [s].[t]]x]'],
  ['oracle', 'oracle', '', 't', 'SELECT *\nFROM "t"\nWHERE ROWNUM <= 100'],
  ['dameng', 'dameng', 's', 't', 'SELECT *\nFROM "s"."t"\nWHERE ROWNUM <= 100'],
  ['db2', 'db2', 's', 't', 'SELECT *\nFROM "s"."t"\nFETCH FIRST 100 ROWS ONLY']
])('%s 的百行预览保留标识符边界', (dbType, executor, schema, table, expected) => {
  expect(tablePreviewSql(dbType, executor, schema, table)).toBe(expected)
})

const grid = { columns: ['__proto__', '分组', '值'], keys: ['__proto__', '分组'], writable: ['值'] }
it('复合键须完整、可唯一定位；列名作为普通数据传递', () => {
  const cell = editableCell(grid, ['首键', '次键', null], '值')
  expect(Object.entries(cell!.keys)).toEqual([
    ['__proto__', '首键'],
    ['分组', '次键']
  ])
  expect(cell!.original).toBeNull()
  expect(editableCell(grid, ['首键', null, ''], '值')).toBeNull()
  expect(editableCell({ ...grid, keys: [] }, ['首键', '次键', ''], '值')).toBeNull()
  expect(editableCell(grid, ['首键', '次键', ''], '分组')).toBeNull()
  expect(editableCell(grid, ['首键', '次键', ''], '值')?.original).toBe('')
})
it('完整的扩展字符可写，达到驱动截断长度的键或原值不可编辑', () => {
  const valid = '🌱'.repeat(1024),
    cut = valid + '🌱'
  expect(editableCell(grid, [valid, '次键', valid], '值')?.original).toBe(valid)
  expect(editableCell(grid, [cut, '次键', valid], '值')).toBeNull()
  expect(editableCell(grid, [valid, '次键', cut], '值')).toBeNull()
})

function browser() {
  const events = new EventTarget()
  const network = { onLine: true }
  vi.stubGlobal('window', events)
  vi.stubGlobal('navigator', network)
  return { events, network }
}
afterEach(() => {
  vi.unstubAllGlobals()
})

it('状态请求失败时立即清屏并释放原连接，并发故障不会重复关闭', async () => {
  const { events } = browser()
  const check = vi.fn().mockRejectedValue(new Error('503'))
  const close = vi.fn(),
    ended = vi.fn()
  const tab = watchDatabaseTab(new AbortController().signal, check, close, ended)
  await vi.waitFor(() => expect(ended).toHaveBeenCalledOnce())
  events.dispatchEvent(new Event('focus'))
  tab.stop()
  expect(tab.signal.aborted).toBe(true)
  expect(check).toHaveBeenCalledOnce()
  expect(close).toHaveBeenCalledOnce()
  tab.dispose()
})

it.each(['恢复网络', '切换登录', '卸载标签'])('离线后%s，只对仍归属原登录的标签补发关闭', action => {
  const { events, network } = browser()
  const login = new AbortController(),
    close = vi.fn(),
    ended = vi.fn()
  const tab = watchDatabaseTab(login.signal, () => Promise.resolve(), close, ended)
  network.onLine = false
  events.dispatchEvent(new Event('offline'))
  expect(ended).toHaveBeenCalledOnce()
  expect(tab.signal.aborted).toBe(true)
  expect(close).not.toHaveBeenCalled()
  if (action === '切换登录') login.abort()
  if (action === '卸载标签') tab.dispose()
  network.onLine = true
  events.dispatchEvent(new Event('online'))
  events.dispatchEvent(new Event('online'))
  expect(close).toHaveBeenCalledTimes(action === '恢复网络' ? 1 : 0)
  tab.dispose()
})

it('挂载检查的迟到失败不会在卸载或 StrictMode 重挂后关闭标签', async () => {
  browser()
  const login = new AbortController(),
    close = vi.fn(),
    ended = vi.fn()
  let reject!: () => void
  const stale = new Promise<void>((_, fail) => {
    reject = fail
  })
  const first = watchDatabaseTab(login.signal, () => stale, close, ended)
  first.dispose()
  const live = watchDatabaseTab(login.signal, () => Promise.resolve(), close, ended)
  reject()
  await Promise.resolve()
  expect(close).not.toHaveBeenCalled()
  expect(ended).not.toHaveBeenCalled()
  expect(live.signal.aborted).toBe(false)
  live.dispose()
})
