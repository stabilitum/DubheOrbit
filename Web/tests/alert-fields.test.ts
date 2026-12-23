import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'

import { AlertFields, type AlertItem } from '@/routes/(main)/(app)/alerts/-common'

const alert: AlertItem = {
  id: 'alert-42',
  eventTime: 1000,
  level: 'warning',
  sourceName: '测试设备',
  eventType: 'trap',
  content: '计数器变化',
  repeatCount: 0,
  firstSeenAt: 1000,
  lastSeenAt: 1000,
  status: 'open'
}

describe('告警属性', () => {
  it('按原文显示 OID 和诊断信息，保留大整数并转义非 JSON 文本', () => {
    const item = {
      ...alert,
      profileId: 'oid-42',
      rawOidJson: '{"counter":18446744073709551615}',
      rawPayloadJson: '<b>原文</b>'
    }
    const html = renderToStaticMarkup(createElement(AlertFields, { item }))
    for (const value of ['alert-42', 'oid-42', '18446744073709551615', '&lt;b&gt;原文&lt;/b&gt;']) {
      expect(html).toContain(value)
    }
  })

  it('旧记录缺少诊断数据时显示空值，保留零计数', () => {
    const html = renderToStaticMarkup(createElement(AlertFields, { item: { ...alert, rawPayloadJson: '' } }))
    for (const label of ['完整 OID 信息', '原始信息']) {
      expect(html).toMatch(new RegExp(`<dt>${label}</dt><dd[^>]*>—</dd>`))
    }
    expect(html).toMatch(/<dt>重复次数<\/dt><dd[^>]*>0<\/dd>/)
  })
})
