import { defineConfig } from '@playwright/test'
import { connect } from 'node:tls'
import { certificatePin } from '../e2e/certificate-pin'

// 只对用户网络下的固定测试机运行，不启动 Vite、数据库或 CI 账号 fixture。
const host = '192.168.40.60'
// 用户免验测试 CA。先无凭据读取目标当前公钥，仅允许本次 Chromium 对该公钥忽略证书错误。
const pin = await new Promise<string>((resolve, reject) => {
  const socket = connect({ host, port: 443, rejectUnauthorized: false }, () => {
    try {
      const cert = socket.getPeerX509Certificate()
      if (!cert) throw new Error('测试机未提供 TLS 证书')
      resolve(certificatePin(cert))
    } catch (error) {
      reject(error)
    } finally {
      socket.destroy()
    }
  })
  socket.setTimeout(8000, () => socket.destroy(new Error('测试机 TLS 握手超时')))
  socket.on('error', reject)
})
export default defineConfig({
  testDir: '.',
  projects: [
    { name: 'provision', testMatch: 'provision.spec.ts' },
    { name: 'devices', testMatch: 'devices.spec.ts', dependencies: ['provision'] },
    { name: 'diagnosis', testMatch: 'diagnosis.spec.ts', dependencies: ['devices'] },
    { name: 'remote', testMatch: 'test-host.spec.ts', dependencies: ['diagnosis'] }
  ],
  workers: 1,
  retries: 0,
  timeout: 90_000,
  reporter: 'line',
  preserveOutput: 'never',
  use: {
    baseURL: `https://${host}`,
    serviceWorkers: 'block',
    trace: 'off',
    screenshot: 'off',
    video: 'off',
    launchOptions: { args: [`--ignore-certificate-errors-spki-list=${pin}`] }
  }
})
