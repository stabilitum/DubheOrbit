import type { ScriptForm, ScriptRow } from '@/lib/api/scripts'

export const capabilities = {
  'log.info': '日志',
  'notify.email': '邮件通知',
  'notify.webhook': 'Webhook 通知',
  'notify.sms': '短信通知',
  'db.read': '沙箱读取',
  'db.write': '沙箱写入'
}
export const events = {
  'snmp.alert.raised': 'SNMP 告警触发',
  'snmp.alert.cleared': 'SNMP 告警恢复',
  'device.online': '设备上线',
  'device.offline': '设备离线',
  'user.login': '用户登录',
  'asset.changed': '资产变更',
  'timer.10m': '每 10 分钟',
  'timer.hourly': '每小时',
  'timer.daily': '每天'
}
export const marker = '# adms:ansible'
export const templates = {
  IDCL: 'event void main(Record alert) {\n  log.info("收到事件");\n}',
  Ansible: `${marker}\n- name: 处理事件\n  hosts: localhost\n  gather_facts: false\n  tasks:\n    - ansible.builtin.debug:\n        msg: 已收到事件`
}
export function language(source: string) {
  return source.split('\n', 1)[0]?.trim() === marker ? 'Ansible' : 'IDCL'
}
// 详情还包含只读属性，不能直接展开后回传给严格校验字段的写入接口。
export function draft(row?: ScriptRow): ScriptForm {
  if (!row)
    return {
      name: '',
      sourceText: templates.IDCL,
      capabilities: ['log.info'],
      eventBindings: [],
      enabled: false,
      instructionBudgetPerRun: 100000,
      timeoutSeconds: 30,
      maxMemoryMb: 64
    }
  const {
    id,
    name,
    sourceText,
    capabilities,
    eventBindings,
    enabled,
    instructionBudgetPerRun,
    timeoutSeconds,
    maxMemoryMb
  } = row
  return {
    id,
    name,
    sourceText,
    capabilities,
    eventBindings,
    enabled,
    instructionBudgetPerRun,
    timeoutSeconds,
    maxMemoryMb
  }
}
