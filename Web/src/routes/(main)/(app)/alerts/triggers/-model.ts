export const operators = {
  gt: '大于',
  ge: '大于等于',
  lt: '小于',
  le: '小于等于',
  eq: '等于',
  ne: '不等于',
  change: '值变化',
  nodata: '无数据'
}
export interface TriggerSummary {
  id: string
  name: string
  deviceName?: string | null
  specificItem: boolean
  operator: keyof typeof operators
  threshold?: string | null
  nodataSeconds: number
  level: string
  enabled: boolean
}
export interface TriggerRule extends Omit<TriggerSummary, 'specificItem'> {
  deviceId?: string
  itemId?: string
  description?: string
  updatedAt: number
}
