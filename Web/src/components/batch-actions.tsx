import { Button } from '@/components/ui/button'

/** 统一批量模式入口，读写权限由页面与服务端分别校验。 */
export function BatchActions({
  active,
  toggle,
  edit,
  remove,
  canEdit,
  canDelete
}: {
  active: boolean
  toggle: () => void
  edit?: () => void
  remove: () => void
  canEdit?: boolean
  canDelete: boolean
}) {
  return (
    <>
      <Button variant="outline" onClick={toggle}>
        {active ? '退出批量操作' : '批量操作'}
      </Button>
      {active && (
        <>
          {edit && (
            <Button variant="outline" disabled={!canEdit} onClick={edit}>
              批量编辑
            </Button>
          )}
          <Button variant="outline" disabled={!canDelete} onClick={remove}>
            批量删除
          </Button>
        </>
      )}
    </>
  )
}
