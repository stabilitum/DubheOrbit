import { useRef, useState, type FormEvent } from 'react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'
import type { ActionRule } from './route'

export function RuleForm({
  session,
  row,
  busy,
  setBusy,
  done
}: {
  session: string
  row?: ActionRule
  busy: boolean
  setBusy: (v: boolean) => void
  done: () => void
}) {
  const [name, setName] = useState(row?.name ?? '')
  const [dsl, setDsl] = useState(row?.ruleText ?? '')
  const [priority, setPriority] = useState(String(row?.priority ?? 100))
  const [enabled, setEnabled] = useState(row?.enabled ?? true)
  const [description, setDescription] = useState(row?.description ?? '')
  const [error, fail] = useState('')
  const lock = useRef(false)
  async function save(event: FormEvent) {
    event.preventDefault()
    if (lock.current) return
    lock.current = true
    setBusy(true)
    fail('')
    try {
      const opToken = await silentOperationToken(OpTokenScopes.snmpActionRuleWrite, session)
      if (session !== getSessionId()) throw new Error('登录身份已变更')
      await http.post(
        '/snmp/action-rules',
        {
          id: row?.id,
          name: name.trim(),
          ruleText: dsl.trim(),
          enabled,
          priority: Number(priority),
          description: description.trim() || undefined,
          opToken
        },
        { skipAuthRefresh: true, silent: true }
      )
      if (session === getSessionId()) done()
    } catch (err) {
      fail(err instanceof Error ? err.message : '保存失败，请重试。')
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return (
    <form onSubmit={save} className="overflow-y-auto p-4">
      <fieldset disabled={busy} className="grid gap-4">
        <label>
          规则名称
          <Input value={name} required maxLength={255} onChange={e => setName(e.target.value)} />
        </label>
        <label>
          规则内容（DSL）
          <Textarea
            rows={5}
            value={dsl}
            required
            maxLength={4000}
            placeholder="WHEN 条件 THEN 动作"
            onChange={e => setDsl(e.target.value)}
          />
        </label>
        <details>
          <summary>规则语法速查</summary>
          <p>条件字段：level、device、source、event、oid.name、value、repeat、duration。用 AND、OR 或括号组合条件。</p>
          <p>动作：email、webhook、sms、escalate、silence；多个动作用逗号分隔。外发目标须已获授权。</p>
          <code>WHEN level &gt;= ERROR AND repeat &gt;= 3 THEN silence(for=30m)</code>
          <Button
            type="button"
            variant="outline"
            disabled={Boolean(dsl.trim())}
            onClick={() => setDsl('WHEN level >= ERROR AND repeat >= 3 THEN silence(for=30m)')}
          >
            填入示例
          </Button>
        </details>
        <label>
          优先级
          <Input
            type="number"
            required
            min={0}
            max={10000}
            step={1}
            value={priority}
            onChange={e => setPriority(e.target.value)}
          />
        </label>
        <label className="flex items-center gap-2">
          <Checkbox checked={enabled} onCheckedChange={setEnabled} />
          启用规则
        </label>
        <label>
          说明
          <Textarea value={description} maxLength={1000} onChange={e => setDescription(e.target.value)} />
        </label>
        {error && <p role="alert">{error}</p>}
        <Button type="submit" disabled={busy}>
          {busy ? '正在保存…' : '保存规则'}
        </Button>
      </fieldset>
    </form>
  )
}
