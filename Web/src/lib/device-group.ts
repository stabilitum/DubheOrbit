import type { AssetGroup } from './api/asset-groups'

interface GroupNetwork {
  groupId?: string
  name: string
  cidrs: string[]
  autoAssign: boolean
}

/** 向导统一用 DEFAULT 表示当前部门默认组，候选项只列同部门的自定义分组。 */
export function wizardGroups(groups: AssetGroup[], departmentId: string | undefined) {
  return groups.filter(group => group.departmentId === departmentId && !group.isDefault)
}

function addressBytes(text: string): number[] | undefined {
  if (!text.includes(':')) {
    const parts = text.split('.')
    if (parts.length !== 4 || parts.some(part => !/^(?:0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255)) return
    return parts.map(Number)
  }
  if (!/^[\da-f:.]+$/i.test(text)) return
  try {
    const canonical = new URL(`http://[${text}]/`).hostname.slice(1, -1)
    const [left, right] = canonical.split('::').map(side => (side ? side.split(':') : []))
    const words = right
      ? [...left, ...Array.from<string>({ length: 8 - left.length - right.length }).fill('0'), ...right]
      : left
    return words.flatMap(word => [Number.parseInt(word, 16) >> 8, Number.parseInt(word, 16) & 255])
  } catch {
    return undefined
  }
}

function network(text: string) {
  const match = /^([^/]+)\/(0|[1-9]\d{0,2})$/.exec(text)
  if (!match) return
  const bytes = addressBytes(match[1])
  const prefix = Number(match[2])
  if (!bytes || prefix > bytes.length * 8) return
  const masks = bytes.map((_, i) => (255 << (8 - Math.max(0, Math.min(8, prefix - i * 8)))) & 255)
  return { prefix, masks, bytes: bytes.map((byte, i) => byte & masks[i]) }
}

/** 对合法的字面地址选择最长匹配网段，同长度按分组名确定唯一结果。 */
export function defaultGroup(address: string, groups: GroupNetwork[]): string {
  const bytes = addressBytes(address.trim())
  let best = 'DEFAULT'
  let longest = -1
  if (!bytes) return best
  for (const group of groups.filter(item => item.autoAssign)) {
    for (const cidr of group.cidrs) {
      const net = network(cidr)
      if (
        !net ||
        net.bytes.length !== bytes.length ||
        !net.bytes.every((byte, i) => byte === (bytes[i] & net.masks[i]))
      )
        continue
      if (net.prefix > longest || (net.prefix === longest && group.name < best)) {
        longest = net.prefix
        best = group.name
      }
    }
  }
  return groups.find(group => group.name === best)?.groupId ?? best
}
