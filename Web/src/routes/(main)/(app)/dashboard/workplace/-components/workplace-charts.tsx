import { useState } from 'react'
import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from 'recharts'

import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ChartContainer, ChartTooltip, ChartTooltipContent } from '@/components/ui/chart'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'

const dailyConnections = [
  9, 13, 8, 17, 11, 19, 13, 12, 23, 18, 16, 21, 25, 12, 19, 18, 22, 14, 27, 20, 18, 21, 30, 23, 25, 19, 22, 17, 28, 24
]
const monthlyConnections = [412, 385, 447, 519, 478, 542]
const inventory = [152, 166, 172, 185, 193, 212].map((devices, i) => ({ month: `${i + 1} 月`, devices }))
const chartConfig = { devices: { label: '设备数量', color: 'var(--chart-1)' } }
const ranges = { days: '30 天', months: '6 个月' } as const
type Range = keyof typeof ranges

export function WorkplaceActivity() {
  const [range, setRange] = useState<Range>('days')
  const [selection, select] = useState<number | null>(null)
  const daily = range === 'days'
  const counts = daily ? dailyConnections : monthlyConnections
  const max = Math.max(...counts)
  const total = selection === null ? counts.reduce((sum, value) => sum + value, 0) : counts[selection]!
  const ssh = Math.round(total * 0.64)
  const rdp = Math.round(total * 0.25)
  function label(i: number) {
    return daily ? `第 ${i + 1} 天` : `${i + 1} 月`
  }
  return (
    <Card role="region" aria-labelledby="workplace-activity-title" className="@container/activity">
      <CardHeader className="flex flex-wrap items-start justify-between gap-2">
        <div className="space-y-1">
          <CardTitle>
            <h2 id="workplace-activity-title">连接活动</h2>
          </CardTitle>
          <CardDescription>示例数据 · 选择时间段查看协议分布</CardDescription>
        </div>
        <ToggleGroup
          aria-label="活动时间范围"
          variant="outline"
          size="sm"
          spacing={0}
          value={[range]}
          onValueChange={([next]) => {
            if (next === 'days' || next === 'months') {
              setRange(next)
              select(null)
            }
          }}
        >
          {Object.entries(ranges).map(([value, title]) => (
            <ToggleGroupItem
              key={value}
              value={value}
              className="aria-pressed:bg-primary aria-pressed:text-primary-foreground"
            >
              {title}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </CardHeader>
      <CardContent className="grid min-w-0 grid-cols-1 gap-4 @[35rem]/activity:grid-cols-[minmax(0,2.2fr)_minmax(12rem,1fr)] @[35rem]/activity:gap-5">
        <div className="min-w-0">
          <div className="flex h-48 items-end gap-px border-b px-1">
            {counts.map((count, index) => (
              <button
                key={index}
                type="button"
                className="group flex h-full min-w-0 flex-1 items-end justify-center rounded-sm focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
                aria-label={`${label(index)}，${count} 次连接`}
                aria-pressed={selection === index}
                title={`${label(index)} · ${count} 次连接`}
                onClick={() => select(selection === index ? null : index)}
              >
                <span
                  className="w-full max-w-9 rounded-t-sm bg-primary/60 transition-colors group-hover:bg-primary group-aria-pressed:bg-primary"
                  style={{ height: `${(count / max) * 95}%` }}
                />
              </button>
            ))}
          </div>
          <div className="mt-2 flex justify-between text-xs text-muted-foreground">
            <span>{label(0)}</span>
            <span>{label(counts.length - 1)}</span>
          </div>
        </div>
        <div className="min-w-0 space-y-2" aria-live="polite">
          <div className="flex h-8 items-center justify-between gap-2">
            <h3 className="text-sm font-medium">{selection === null ? '协议分布' : label(selection)}</h3>
            {selection !== null && (
              <Button size="sm" variant="ghost" onClick={() => select(null)}>
                查看全部
              </Button>
            )}
          </div>
          <dl className="divide-y">
            {Object.entries({ SSH: ssh, RDP: rdp, 数据库: total - ssh - rdp }).map(([protocol, count]) => (
              <div key={protocol} className="flex min-h-8 items-center justify-between gap-2 text-sm">
                <dt>{protocol}</dt>
                <dd className="font-medium tabular-nums">{count} 次</dd>
              </div>
            ))}
          </dl>
        </div>
      </CardContent>
    </Card>
  )
}

export function WorkplaceTrend() {
  return (
    <Card role="region" aria-labelledby="workplace-trend-title">
      <CardHeader>
        <CardTitle>
          <h2 id="workplace-trend-title">资产趋势</h2>
        </CardTitle>
        <CardDescription>示例数据 · 月末纳管设备数量</CardDescription>
      </CardHeader>
      <CardContent>
        <ChartContainer config={chartConfig} debounce={220} className="aspect-auto h-40 w-full">
          <AreaChart accessibilityLayer data={inventory} margin={{ top: 8, right: 22, bottom: 0, left: 0 }}>
            <CartesianGrid vertical={false} strokeOpacity={0.5} />
            <XAxis dataKey="month" tickLine={false} axisLine={false} tickMargin={6} />
            <YAxis width="auto" tickLine={false} axisLine={false} />
            <ChartTooltip cursor={false} content={<ChartTooltipContent indicator="line" />} />
            <Area
              dataKey="devices"
              type="monotone"
              stroke="var(--color-devices)"
              fill="var(--color-devices)"
              fillOpacity={0.13}
            />
          </AreaChart>
        </ChartContainer>
      </CardContent>
    </Card>
  )
}
