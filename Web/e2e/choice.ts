import { expect, type Locator } from '@playwright/test'

/** 动画期间只读取暴露给辅助技术的当前值。 */
export function choiceValue(trigger: Locator) {
  return trigger.locator('[data-slot="select-value"]:not([aria-hidden="true"])')
}

/** 经用户可见的弹层点击选项，同时支持按显示文字或稳定的业务值定位。 */
export async function chooseOption(trigger: Locator, choice: string | { value?: string; label: string }) {
  await trigger.click()
  const list = trigger.page().getByRole('listbox')
  if (typeof choice !== 'string') {
    const item = list.getByRole('option', { name: choice.label, exact: true })
    if (choice.value !== undefined) await expect(item).toHaveAttribute('data-value', choice.value)
    await item.click()
    return
  }
  await list.locator(`[role="option"][data-value=${JSON.stringify(choice)}]`).click()
}
