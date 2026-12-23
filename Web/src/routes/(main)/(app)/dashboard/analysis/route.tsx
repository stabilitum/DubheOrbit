import { useState } from 'react'
import { createFileRoute } from '@tanstack/react-router'
import { Area, Bar, BarChart, CartesianGrid, Cell, ComposedChart, Line, Pie, PieChart, XAxis, YAxis } from 'recharts'

import { DashboardOverview } from '@/components/dashboard-overview'
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent
} from '@/components/ui/chart'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'
import { dashboardChartColor } from '../-chart-color'

export const Route = createFileRoute('/(main)/(app)/dashboard/analysis')({ component: Analysis })

const trendConfig = {
  views: { label: '访问量', color: dashboardChartColor(0) },
  ips: { label: '独立 IP', color: dashboardChartColor(1) }
}
const countConfig = { value: { label: '访问量', color: dashboardChartColor(0) } }
const sampleTrend = [
  67, 80, 73, 78, 87, 42, 39, 75, 86, 94, 84, 92, 51, 43, 87, 95, 99, 93, 103, 56, 48, 92, 100, 94, 105, 119, 65, 52,
  108, 117
].map((views, index) => ({ day: `${index + 1} 日`, views, ips: Math.round(views * 0.63) }))

function AccessTrend() {
  const [days, setDays] = useState(7)
  return (
    <Card className="@container/card">
      <CardHeader>
        <CardTitle>
          <h2>访问趋势</h2>
        </CardTitle>
        <CardDescription>访问量与独立 IP · 示例数据</CardDescription>
        <CardAction>
          <ToggleGroup
            aria-label="趋势周期"
            variant="outline"
            size="sm"
            spacing={0}
            value={[String(days)]}
            onValueChange={([next]) => {
              if (next === '7' || next === '30') setDays(Number(next))
            }}
          >
            <ToggleGroupItem value="7">近 7 天</ToggleGroupItem>
            <ToggleGroupItem value="30">近 30 天</ToggleGroupItem>
          </ToggleGroup>
        </CardAction>
      </CardHeader>
      <CardContent>
        <ChartContainer config={trendConfig} debounce={220} className="aspect-auto h-60 w-full">
          <ComposedChart accessibilityLayer data={sampleTrend.slice(-days)} margin={{ left: 4, right: 12 }}>
            <CartesianGrid vertical={false} strokeOpacity={0.5} />
            <XAxis dataKey="day" axisLine={false} tickLine={false} tickMargin={8} minTickGap={20} />
            <ChartTooltip content={<ChartTooltipContent indicator="line" />} />
            <ChartLegend content={<ChartLegendContent />} />
            <Area
              dataKey="views"
              type="monotone"
              fill="var(--color-views)"
              fillOpacity={0.15}
              stroke="var(--color-views)"
            />
            <Line dataKey="ips" type="monotone" stroke="var(--color-ips)" dot={false} strokeWidth={2} />
          </ComposedChart>
        </ChartContainer>
      </CardContent>
    </Card>
  )
}

type Distribution = {
  title: string
  kind: 'bars' | 'rank' | 'pie'
  values: [string, number][]
}

const timeslots: Distribution = {
  title: '访问时段',
  kind: 'bars',
  values: [
    ['0–4 时', 12],
    ['4–8 时', 18],
    ['8–12 时', 125],
    ['12–16 时', 134],
    ['16–20 时', 98],
    ['20–24 时', 36]
  ]
}
const breakdowns: Distribution[] = [
  {
    title: '热门模块',
    kind: 'rank',
    values: [
      ['工作台', 138],
      ['设备管理', 110],
      ['用户管理', 65],
      ['个人中心', 49]
    ]
  },
  {
    title: '操作系统分布',
    kind: 'pie',
    values: [
      ['Windows', 150],
      ['macOS', 79],
      ['Linux', 67],
      ['其他', 19]
    ]
  },
  {
    title: '浏览器分布',
    kind: 'pie',
    values: [
      ['Chrome', 145],
      ['Edge', 86],
      ['Firefox', 49],
      ['Safari', 35]
    ]
  }
]
const regions: Distribution = {
  title: '访问地区',
  kind: 'rank',
  values: [
    ['浙江', 108],
    ['北京', 95],
    ['上海', 89],
    ['江苏', 82],
    ['广东', 73]
  ]
}

function DistributionCard({ title, kind, values }: Distribution) {
  const data = values.map(([name, value]) => ({ name, value }))
  const vertical = kind === 'rank'
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>{title}</h2>
        </CardTitle>
        <CardDescription>示例数据</CardDescription>
      </CardHeader>
      <CardContent>
        {kind === 'pie' ? (
          <>
            <ChartContainer config={countConfig} debounce={220} className="aspect-auto h-48 w-full">
              <PieChart>
                <ChartTooltip content={<ChartTooltipContent nameKey="name" />} />
                <Pie data={data} dataKey="value" nameKey="name" innerRadius={48} outerRadius={80} paddingAngle={2}>
                  {data.map(({ name }, index) => (
                    <Cell key={name} fill={dashboardChartColor(index)} />
                  ))}
                </Pie>
              </PieChart>
            </ChartContainer>
            <div className="mt-2 flex flex-wrap justify-center gap-x-3 gap-y-1">
              {data.map(({ name }, index) => (
                <div key={name} className="flex items-center gap-1.5 text-xs text-muted-foreground">
                  <span
                    className="size-2 shrink-0 rounded-[2px]"
                    style={{ backgroundColor: dashboardChartColor(index) }}
                  />
                  {name}
                </div>
              ))}
            </div>
          </>
        ) : (
          <ChartContainer config={countConfig} debounce={220} className="aspect-auto h-60 w-full">
            <BarChart
              accessibilityLayer
              data={data}
              layout={vertical ? 'vertical' : 'horizontal'}
              margin={{ left: 4, right: 12, top: 8, bottom: 0 }}
            >
              <CartesianGrid horizontal={!vertical} vertical={vertical} strokeOpacity={0.5} />
              {vertical ? (
                <>
                  <XAxis type="number" hide />
                  <YAxis type="category" dataKey="name" width="auto" tickLine={false} axisLine={false} tickMargin={4} />
                </>
              ) : (
                <>
                  <XAxis dataKey="name" tickLine={false} axisLine={false} tickMargin={8} />
                  <YAxis type="number" hide />
                </>
              )}
              <ChartTooltip cursor={false} content={<ChartTooltipContent indicator="line" />} />
              <Bar
                dataKey="value"
                fill="var(--color-value)"
                radius={vertical ? [0, 4, 4, 0] : [4, 4, 0, 0]}
                barSize={vertical ? 14 : 28}
              />
            </BarChart>
          </ChartContainer>
        )}
      </CardContent>
    </Card>
  )
}

function Analysis() {
  return (
    <DashboardOverview>
      <div className="grid grid-cols-1 items-stretch gap-4 xl:grid-cols-3">
        <div className="xl:col-span-2">
          <AccessTrend />
        </div>
        <DistributionCard {...timeslots} />
      </div>
      <div className="grid grid-cols-1 items-stretch gap-4 md:grid-cols-2 xl:grid-cols-3">
        {breakdowns.map(item => (
          <DistributionCard key={item.title} {...item} />
        ))}
      </div>
      <DistributionCard {...regions} />
    </DashboardOverview>
  )
}
