import { CheckableTree } from '@/components/checkable-tree'
import { Tree, type TreeNodeData } from '@/components/ui/tree'

export type CatalogFeature = { key: string; name: string; module: string }
export type RoleFeatureAccess = CatalogFeature & { inPackage: boolean; roleGranted: boolean }

/** 服务端目录已按模块排序；仅在角色详情中附上同一快照的套餐与角色判断。 */
export function FeatureAccessTree({
  features,
  emptyText,
  selection
}: {
  features: (CatalogFeature | RoleFeatureAccess)[]
  emptyText: string
  selection?: { allowed: Set<string>; selected: string[]; change: (keys: (string | number)[]) => void }
}) {
  const groups = new Map<string, TreeNodeData[]>()
  for (const feature of features) {
    const items = groups.get(feature.module) ?? []
    let access: string | undefined
    if ('inPackage' in feature) {
      if (!selection) access = feature.roleGranted ? '角色已授予' : '角色未授予'
      if (selection && !selection.allowed.has(feature.key)) access = '不可委派'
      if (!feature.inPackage) access = '套餐不提供'
    }
    items.push({
      id: feature.key,
      label: feature.name,
      disabled: selection && !selection.allowed.has(feature.key),
      subtitle: access && <span className="text-xs text-muted-foreground">{access}</span>
    })
    groups.set(feature.module, items)
  }
  const nodes = Array.from(groups, ([label, children]) => ({ id: `module:${label}`, label, children }))
  if (selection) {
    return (
      <CheckableTree
        data={nodes}
        checkedKeys={selection.selected}
        onCheckedChange={selection.change}
        searchPlaceholder="搜索功能名称"
        emptyText={emptyText}
        fillHeight
      />
    )
  }
  return <Tree data={nodes} defaultExpandAll emptyText={emptyText} />
}
