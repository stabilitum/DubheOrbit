import { ChoiceField } from '@/components/choice-field'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import type { PageResp } from '@/lib/api/types'
import { http } from '@/lib/http'

/** 搜索和翻页时清空原选择，避免提交当前不可见的套餐。 */
export function PlatformPackagePicker({
  session,
  packageId,
  setPackageId,
  exclude,
  customerCode
}: {
  session: string | null
  packageId: string
  setPackageId: (id: string) => void
  exclude?: string
  customerCode?: string
}) {
  const [page, setPage] = useState(1)
  const [keyword, setKeyword] = useState('')
  const packages = useQuery({
    queryKey: ['platform', session, 'packages', customerCode ?? null, keyword, page, 'picker'],
    queryFn: ({ signal }) =>
      http.get<PageResp<{ id: string; name: string; code: string }>>(
        customerCode ? `/tenant/customers/${encodeURIComponent(customerCode)}/package` : '/platform/packages',
        {
          signal,
          query: { page, pageSize: 20, keyword }
        }
      )
  })
  return (
    <>
      <label>
        查找套餐
        <Input
          value={keyword}
          maxLength={128}
          onChange={e => {
            setKeyword(e.target.value)
            setPage(1)
            setPackageId('')
          }}
        />
      </label>
      <label>
        套餐
        <ChoiceField
          required
          aria-label="套餐"
          className="w-full"
          value={packageId}
          onValueChange={value => setPackageId(value)}
          options={[
            { value: '', label: '请选择套餐' },
            ...(packages.data?.list.map(p => ({
              value: p.id,
              label: `${p.name}（${p.code}）`,
              disabled: p.id === exclude
            })) ?? [])
          ]}
        />
      </label>
      {packages.isError && (
        <Button type="button" onClick={() => void packages.refetch()}>
          重试加载套餐
        </Button>
      )}
      <div className="flex gap-2">
        <Button
          type="button"
          disabled={page === 1}
          onClick={() => {
            setPackageId('')
            setPage(page - 1)
          }}
        >
          上一页
        </Button>
        <Button
          type="button"
          disabled={page * 20 >= (packages.data?.total ?? 0)}
          onClick={() => {
            setPackageId('')
            setPage(page + 1)
          }}
        >
          下一页
        </Button>
      </div>
    </>
  )
}
