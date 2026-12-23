import { LoadingState } from '@/components/loading-state'
import { ChoiceField } from '@/components/choice-field'
import { ReviewForm } from '@/components/review-form'
import { WatermarkLayer } from '@/components/watermark-layer'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { useDetailQuery } from '@/hooks/use-detail-query'
import { http } from '@/lib/http'
import { sha256Hex } from '@/lib/sha256-hex'
import { OpTokenScopes } from '@/security/op-token-scopes'

type Rule = { id: string; name: string; seconds: number; revision: number }
type Report = {
  version: string | null
  ruleId: string | null
  ruleName: string | null
  oldSeconds: number | null
  newSeconds: number | null
  approved: boolean
  pending: boolean
  refused: boolean
  applied: boolean
}
export function NodataReport({
  ticket,
  session,
  close
}: {
  ticket: { id: string; customer: string; operator: string; deviceId: string; received: boolean }
  session: string
  close: () => void
}) {
  const url = `/user-center/device-diagnoses/${ticket.id}/report`
  const query = useDetailQuery(
    ['diagnosis-report', session, ticket.id, ticket.received],
    (_, signal) =>
      http.get<{ report: Report; rules: Rule[] }>(url, {
        signal,
        query: { customer: !ticket.received },
        silent: true,
        skipAuthRefresh: true
      }),
    ticket.id,
    { revalidateScope: true }
  )
  const data = query.data
  const scope = async (...fields: string[]) =>
    OpTokenScopes.diagnosisReportPrefix + (await sha256Hex(fields.join('\0')))
  const opts = { silent: true, skipAuthRefresh: true }
  const selected = (f: FormData) => {
    const r = data?.rules.find(rule => rule.id === String(f.get('rule')))
    if (!r) throw new Error('请选择设备上的现有规则')
    return r
  }
  const action = ticket.received ? 'execute' : 'approve'
  return (
    <Dialog
      open
      onOpenChange={v => {
        if (!v) close()
      }}
    >
      <DialogContent className="max-h-[90dvh] overflow-y-auto">
        <WatermarkLayer text={ticket.operator} panel />
        <DialogHeader>
          <DialogTitle>无数据告警等待时间变更</DialogTitle>
        </DialogHeader>
        <p>
          客户：{ticket.customer} · 设备：{ticket.deviceId} · 诊断人员：{ticket.operator}
        </p>
        {query.isError ? (
          <p role="alert">无法读取变更报告，请确认工单、设备及规则编辑授权仍有效。</p>
        ) : !data ? (
          <LoadingState label="正在读取报告…" />
        ) : (
          <>
            {data.report.version ? (
              <p>
                规则：{data.report.ruleName}（{data.report.ruleId}）<br />
                等待时间：{data.report.oldSeconds} 秒 → {data.report.newSeconds} 秒<br />
                状态：
                {data.report.applied
                  ? '已执行'
                  : data.report.pending
                    ? '正在核对执行回执'
                    : data.report.refused
                      ? '未执行，请重新拟定报告'
                      : data.report.approved
                        ? '已批准，等待具名诊断人员执行'
                        : '等待客户批准'}
              </p>
            ) : (
              <p>尚无变更报告。</p>
            )}
            {data.report.version &&
              !data.report.applied &&
              !data.report.pending &&
              !data.report.refused &&
              ticket.received === data.report.approved && (
                <ReviewForm
                  key={action + data.report.version}
                  session={session}
                  disabled={query.isFetching}
                  title={ticket.received ? '执行此版本' : '批准此版本'}
                  scope={() => scope(action, ticket.id, data.report.version!)}
                  send={async (_, opToken) => {
                    await http.post(`${url}/${action}`, { version: data.report.version, opToken }, opts)
                    await query.refetch()
                  }}
                >
                  <p>仅此版本和以上等待时间生效。</p>
                </ReviewForm>
              )}
            {ticket.received &&
              !data.report.applied &&
              !data.report.pending &&
              (data.rules.length ? (
                <ReviewForm
                  session={session}
                  disabled={query.isFetching}
                  title={data.report.version ? '替换报告并重新送审' : '提交变更报告'}
                  scope={f => {
                    const r = selected(f)
                    return scope(
                      'propose',
                      ticket.id,
                      data.report.version ?? '',
                      r.id,
                      String(r.revision),
                      String(Number(f.get('seconds')))
                    )
                  }}
                  send={async (f, opToken) => {
                    const r = selected(f)
                    await http.post(
                      url,
                      {
                        previous: data.report.version,
                        ruleId: r.id,
                        revision: r.revision,
                        newSeconds: Number(f.get('seconds')),
                        opToken
                      },
                      opts
                    )
                    await query.refetch()
                  }}
                >
                  <label>
                    目标设备的无数据规则
                    <ChoiceField
                      name="rule"
                      required
                      defaultValue=""
                      aria-label="目标设备的无数据规则"
                      options={[
                        { value: '', label: '选择现有规则', disabled: true },
                        ...data.rules.map(r => ({ value: r.id, label: `${r.name}（${r.seconds} 秒）` }))
                      ]}
                    />
                  </label>
                  <label>
                    新的等待秒数
                    <Input type="number" required min={60} max={7200} step={1} name="seconds" />
                  </label>
                </ReviewForm>
              ) : (
                <p>此设备没有可调整的无数据规则。</p>
              ))}
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}
