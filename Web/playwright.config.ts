import { X509Certificate } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { certificatePin } from './e2e/certificate-pin'
import { fileURLToPath } from 'node:url'

import { defineConfig } from '@playwright/test'

// 测试登录不得回落到共享 Runner 上正在部署的 RDaemon。
const FRONTEND_PORT = 5173
const tlsCert = process.env.ADMS_E2E_TLS_CERT
const tlsKey = process.env.ADMS_E2E_TLS_KEY
if (Boolean(tlsCert) !== Boolean(tlsKey)) throw new Error('浏览器验收需要同一作业的证书和私钥')
const pin = tlsCert ? certificatePin(new X509Certificate(readFileSync(tlsCert))) : null
const BASE_URL = `${pin ? 'https' : 'http'}://127.0.0.1:${FRONTEND_PORT}`
const upstream = process.env.ADMS_E2E_UPSTREAM
if (upstream) {
  if (!pin) throw new Error('登录验收必须使用 HTTPS')
  const url = new URL(upstream)
  if (
    !['127.0.0.1', '[::1]'].includes(url.hostname) ||
    url.protocol !== 'http:' ||
    !url.port ||
    url.port === '18085' ||
    url.username ||
    url.password ||
    url.pathname !== '/' ||
    url.search ||
    url.hash
  ) {
    throw new Error('浏览器验收必须使用独立的回环测试端口')
  }
}
const dist = process.env.ADMS_E2E_DIST === 'true'
if (dist && (!upstream || !process.env.ADMS_E2E_PREVIEW_CSP)) throw new Error('产物验收需要独占后端及部署 CSP')
const webServerEnv = { ADMS_DEV_UPSTREAM: upstream ?? 'http://127.0.0.1:1', ADMS_E2E_SERVER: pin ? 'true' : '' }

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: BASE_URL,
    launchOptions: { args: pin ? [`--ignore-certificate-errors-spki-list=${pin}`] : [] },
    // 固定桌面视口，覆盖平台默认混合布局和深层路由刷新
    viewport: { width: 1440, height: 900 },
    trace: 'off',
    screenshot: 'off'
  },
  webServer: {
    command: `node node_modules/vite/bin/vite.js ${dist ? 'preview ' : ''}--host 127.0.0.1 --port ${FRONTEND_PORT} --strictPort`,
    // 就绪探测只等待作业回环端口；随后 Chromium 使用本次作业的证书公钥进行 HTTPS 验收。
    port: FRONTEND_PORT,
    cwd: fileURLToPath(new URL('.', import.meta.url)),
    reuseExistingServer: false,
    timeout: 120_000,
    env: webServerEnv
  },
  projects: [
    { name: 'provision', testMatch: /provision\.setup\.ts/ },
    {
      name: 'isolation',
      dependencies: ['provision'],
      testMatch: /(?:tenant-isolation|department-transfers)\.spec\.ts/
    },
    { name: 'pagination', testMatch: /pagination\.spec\.ts/ },
    { name: 'platform', testMatch: /(?:workbench|smoke)\.spec\.ts/ },
    { name: 'tenant', dependencies: ['provision'], testMatch: /(?:workbench|smoke)\.spec\.ts/ }
  ]
})
