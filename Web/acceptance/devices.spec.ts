import { chooseOption } from '../e2e/choice'
import { expect, test } from '@playwright/test'
import { readApi, responseFor, submitLoginForm } from '../e2e/helpers'
import { inventory, required } from './device-inventory'
import { trustedKey } from './ssh-host'
import { logoutViaMenu, openVerifiedLogin } from './session'

test('干净部署后通过三步向导登记指定的 Windows 与 Linux 并分配给验收账号', async ({ page, baseURL }) => {
  test.setTimeout(420_000)
  const code = required('TENANT_CODE'),
    user = required('TENANT_USER'),
    password = required('TENANT_PASSWORD')
  const targets = [
    {
      protocol: 'rdp',
      system: 'Windows',
      host: '192.168.40.62',
      port: 3389,
      username: 'admin',
      name: required('RDP_DEVICE'),
      password: required('RDP_PASSWORD')
    },
    {
      protocol: 'ssh',
      system: 'Linux',
      host: '192.168.40.64',
      port: 22,
      username: 'root',
      name: required('SSH_DEVICE'),
      password: required('SSH_PASSWORD')
    }
  ]
  if (!/^Accept-[A-Za-z0-9_-]{1,40}$/i.test(code) || targets[0].name === targets[1].name)
    throw new Error('需要独立验收租户和不同的设备名称')
  const key = trustedKey()
  await openVerifiedLogin(page, baseURL)
  await submitLoginForm(page, user, password, code)
  try {
    const profile = await readApi(page, '/api/v1/users/me')
    expect(profile.status).toBe(200)
    expect(profile.body.data).toMatchObject({ username: user, tenantCode: code, bootstrapAdmin: false })
    const ownerId = profile.body.data.id
    const marker = `部署验收 ${required('MERGE_SHA')} ${code}`
    for (const { protocol, system, host, port, username, name, password: secret } of targets) {
      const credentialName = `${marker} ${protocol}`
      const options = await readApi(page, '/api/v1/my-assets/device-credential-options')
      expect(options.status).toBe(200)
      expect(options.body.code).toBe(0)
      const matches = options.body.data.filter((opt: { name: string }) => opt.name === credentialName)
      if (matches.length > 1 || matches.some((opt: { protocol: string }) => opt.protocol !== protocol))
        throw new Error('验收凭据名称冲突，未修改已有凭据')
      const existing = await inventory(page, host, name)
      if (!existing) {
        await page.goto('/assets/devices')
        await page.getByRole('button', { name: '添加设备', exact: true }).click()
        const wizard = page.getByRole('dialog', { name: '添加设备' })
        await wizard.getByRole('button', { name: system, exact: true }).click()
        await expect(wizard.getByLabel('设备平台')).toHaveValue(system)
        await wizard.getByLabel('设备名称').fill(name)
        await wizard.getByLabel('设备地址').fill(host)
        await wizard.getByLabel('备注').fill(marker)
        const remove = wizard.getByRole('button', { name: '删除协议', exact: true })
        for (let n = await remove.count(); n > 1; n--) await remove.nth(n - 1).click()
        const choice = wizard.getByRole('combobox', { name: '协议 1', exact: true })
        if ((await choice.inputValue()) !== protocol.toUpperCase()) {
          await choice.fill(protocol.toUpperCase())
          await page.getByRole('option', { name: protocol.toUpperCase(), exact: true }).click()
        }
        await expect(wizard.getByLabel('首选协议')).toHaveText(protocol.toUpperCase())
        await expect(wizard.getByLabel('端口 1', { exact: true })).toHaveValue(String(port))
        if (protocol === 'ssh') {
          await wizard.getByText('高级连接参数', { exact: true }).click()
          await wizard.getByLabel('SSH 主机公钥（known_hosts）').fill(key.line)
        } else await wizard.getByLabel('验证服务器证书').check()
        await wizard.getByRole('combobox', { name: '设备负责人' }).fill(user)
        await page.getByRole('option', { name: user, exact: true }).click()
        if (matches.length) {
          await wizard.getByRole('button', { name: '选择已有凭据' }).click()
          await chooseOption(wizard.getByLabel('选择要添加的账户'), matches[0].id)
        } else {
          await wizard.getByRole('button', { name: '手动添加' }).click()
          const form = page.getByRole('dialog', { name: '新增凭据' })
          await expect(form.getByLabel('接入协议')).toHaveText(protocol.toUpperCase())
          await form.getByLabel('名称', { exact: true }).fill(credentialName)
          await form.getByLabel('账户名称').fill(username)
          await form.getByLabel('密码', { exact: true }).fill(secret)
          await form.getByRole('button', { name: '保存' }).click()
          await expect(form).toBeHidden()
        }
        const account = wizard
          .getByRole('row')
          .filter({ has: page.getByRole('cell', { name: credentialName, exact: true }) })
        await account.getByRole('radio').check()
        const [probe] = await Promise.all([
          responseFor(page, '/my-assets/devices/test-connection', 'POST'),
          wizard.getByRole('button', { name: '测试并核对' }).click()
        ])
        expect(probe.ok()).toBe(true)
        expect(await probe.json()).toMatchObject({
          code: 0,
          data: { success: true, level: 'protocol', ...(protocol === 'ssh' ? { deviceId: key.deviceId } : {}) }
        })
        await expect(wizard.getByRole('cell', { name: '协议握手成功', exact: true })).toBeVisible()
        if (protocol === 'ssh')
          await expect(wizard.getByRole('row', { name: /SSH DeviceID/ })).toContainText(key.deviceId)
        const [saved] = await Promise.all([
          responseFor(page, '/my-assets/devices', 'POST'),
          wizard.getByRole('button', { name: '完成', exact: true }).click()
        ])
        expect(saved.ok()).toBe(true)
        expect((await saved.json()).code).toBe(0)
      }
      const row = existing ?? (await inventory(page, host, name))
      expect(row).toMatchObject({
        description: marker,
        protocol,
        ownerId,
        authType: 'credential',
        layout: { methods: [{ protocol, port }] },
        ...(protocol === 'rdp'
          ? { rdpValidateCertificate: true }
          : { sshHostKeyLine: key.line, sshHostKeyFingerprint: key.deviceId.slice(7) })
      })
      expect(row.credentialId).toBeTruthy()
      if (existing) expect(matches[0]?.id).toBe(row.credentialId)
    }
  } finally {
    await logoutViaMenu(page, baseURL)
  }
})
