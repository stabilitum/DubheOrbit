import { ChoiceField } from '@/components/choice-field'
import type { DeviceMethod } from '@/lib/api/platforms'
import { databaseCatalogLabel, parameters, protocols } from '@/lib/api/device-wizard'
import { Button } from '@/components/ui/button'
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList
} from '@/components/ui/combobox'
import { Input } from '@/components/ui/input'

const field = 'h-9 min-w-0 rounded-md border bg-background px-2'

export function ConnectionMethods({
  methods,
  preferred,
  change
}: {
  methods: DeviceMethod[]
  preferred: string
  change: (methods: DeviceMethod[], preferred?: string) => void
}) {
  const replace = (index: number, method: DeviceMethod, next?: string) =>
    change(
      methods.map((item, i) => (i === index ? method : item)),
      next
    )
  return (
    <fieldset className="grid gap-2">
      <legend>连接方式</legend>
      {methods.map((method, i) => (
        <div key={method.protocol} className="grid gap-2">
          <div className="flex items-center gap-2">
            <Combobox
              items={protocols}
              value={protocols.find(p => p.value === method.protocol) ?? null}
              itemToStringLabel={p => p.label}
              onValueChange={p => {
                if (!p?.available || methods.some((m, j) => j !== i && m.protocol === p.value)) return
                if (method.protocol !== p.value)
                  replace(i, { protocol: p.value, port: p.port }, method.protocol === preferred ? p.value : undefined)
              }}
            >
              <ComboboxInput aria-label={`协议 ${i + 1}`} placeholder="搜索连接协议" className="min-w-0 flex-1" />
              <ComboboxContent>
                <ComboboxEmpty>没有匹配的协议</ComboboxEmpty>
                <ComboboxList>
                  {(p: (typeof protocols)[number]) => (
                    <ComboboxItem
                      key={p.value}
                      value={p}
                      disabled={!p.available || methods.some((m, j) => j !== i && m.protocol === p.value)}
                    >
                      {p.label}
                      {p.value.startsWith('db:') && `（${databaseCatalogLabel(p.value)}）`}
                    </ComboboxItem>
                  )}
                </ComboboxList>
              </ComboboxContent>
            </Combobox>
            <Input
              aria-label={`端口 ${i + 1}`}
              type="number"
              min={1}
              max={65535}
              className="w-24"
              value={method.port || ''}
              onChange={e => replace(i, { ...method, port: Number(e.target.value) })}
            />
            <Button
              type="button"
              aria-label="在下方添加协议"
              variant="outline"
              disabled={methods.length >= 9}
              onClick={() => {
                const p = protocols.find(p => p.available && !methods.some(m => m.protocol === p.value))
                if (p)
                  change([...methods.slice(0, i + 1), { protocol: p.value, port: p.port }, ...methods.slice(i + 1)])
              }}
            >
              ＋
            </Button>
            <Button
              type="button"
              aria-label="删除协议"
              variant="outline"
              disabled={methods.length === 1}
              onClick={() => change(methods.filter((_, j) => j !== i))}
            >
              −
            </Button>
          </div>
          {databaseCatalogLabel(method.protocol) && (
            <p className="text-sm text-muted-foreground">数据库工作台：{databaseCatalogLabel(method.protocol)}</p>
          )}
          {parameters(method.protocol).map(p => (
            <label key={p.key}>
              {p.label}
              <Input
                value={method.options?.[p.key] ?? ''}
                onChange={e => replace(i, { ...method, options: { ...method.options, [p.key]: e.target.value } })}
              />
            </label>
          ))}
        </div>
      ))}
      <label className="grid">
        首选协议
        <ChoiceField
          className={field}
          value={preferred}
          onValueChange={value => change(methods, value)}
          aria-label="首选协议"
          options={methods.map(m => ({
            value: m.protocol,
            label: protocols.find(p => p.value === m.protocol)?.label ?? m.protocol
          }))}
        />
      </label>
    </fieldset>
  )
}
