/** 按当前驱动生成 100 行只读预览草稿，模式名与表名各自引用。 */
export function tablePreviewSql(dbType: string, executor: string, schema: string, table: string) {
  const quote = (name: string) => {
    if (executor === 'mariadb' || executor === 'goldendb') return '`' + name.replaceAll('`', '``') + '`'
    if (dbType === 'sqlserver') return '[' + name.replaceAll(']', ']]') + ']'
    return '"' + name.replaceAll('"', '""') + '"'
  }
  const source = [schema, table].filter(Boolean).map(quote).join('.')
  if (dbType === 'sqlserver') return `SELECT TOP 100 *\nFROM ${source}`
  const query = `SELECT *\nFROM ${source}`
  if (dbType === 'oracle' || dbType === 'dameng') return `${query}\nWHERE ROWNUM <= 100`
  if (dbType === 'db2') return `${query}\nFETCH FIRST 100 ROWS ONLY`
  return `${query}\nLIMIT 100`
}

interface GridColumns {
  columns: string[]
  keys: string[]
  writable: string[]
}
export type GridCell = { keys: Record<string, string>; column: string; original: string | null }
/** 将数据库标签绑定到打开它的登录。卸载只释放监听器；连接故障才请求关闭。 */
export function watchDatabaseTab(
  login: AbortSignal,
  check: (signal: AbortSignal) => Promise<unknown>,
  close: () => void,
  ended: () => void
) {
  const mounted = new AbortController()
  const work = new AbortController()
  const view = AbortSignal.any([mounted.signal, login])
  const signal = AbortSignal.any([view, work.signal])
  let timer: ReturnType<typeof setTimeout> | undefined
  let pending = false
  function release() {
    if (!view.aborted) close()
  }
  function stop() {
    if (signal.aborted) return
    work.abort()
    clearTimeout(timer)
    ended()
    if (navigator.onLine) release()
    else window.addEventListener('online', release, { once: true, signal: view })
  }
  async function verify() {
    if (signal.aborted || pending) return
    clearTimeout(timer)
    pending = true
    try {
      await check(AbortSignal.any([signal, AbortSignal.timeout(5000)]))
    } catch {
      stop()
    } finally {
      pending = false
      if (!signal.aborted) timer = setTimeout(verify, 5000)
    }
  }
  login.addEventListener('abort', ended, { once: true, signal: mounted.signal })
  window.addEventListener('offline', stop, { signal })
  window.addEventListener('focus', verify, { signal })
  if (login.aborted) ended()
  else if (!navigator.onLine) stop()
  else void verify()
  return {
    signal,
    stop,
    dispose() {
      mounted.abort()
      clearTimeout(timer)
    }
  }
}

// 两个 SQL 驱动都用 LEFT(..., 1025) 投影。按数据库字符而非 UTF-16 码元判断截断。
const complete = (value: string) => Array.from(value).length < 1025
export function editableCell(grid: GridColumns, row: (string | null)[], column: string): GridCell | null {
  if (
    row.length !== grid.columns.length ||
    !grid.keys.length ||
    new Set(grid.columns).size !== grid.columns.length ||
    grid.keys.includes(column) ||
    !grid.writable.includes(column)
  )
    return null
  const keys: Record<string, string> = Object.create(null)
  for (const key of grid.keys) {
    const v = row[grid.columns.indexOf(key)]
    if (v == null || !complete(v)) return null
    keys[key] = v
  }
  const original = row[grid.columns.indexOf(column)]
  if (original === undefined || (original !== null && !complete(original))) return null
  return { keys, column, original }
}
