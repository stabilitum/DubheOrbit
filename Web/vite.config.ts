import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { tanstackRouter } from '@tanstack/router-plugin/vite'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv, type Plugin } from 'vite'

import { buildThemeBootScript } from './src/scripts/theme-boot-script'

const staticDirectory = 'web-static'

/** 首屏绘制前读取主题；脚本作为同源文件发布，遵守 script-src 'self'。 */
function themeBootPlugin(): Plugin {
  const source = buildThemeBootScript()
  const digest = createHash('sha256').update(source).digest('hex').slice(0, 16)
  const fileName = `${staticDirectory}/theme-boot-${digest}.js`
  let base = '/'

  return {
    name: 'adms:theme-boot',
    configResolved(config) {
      base = config.base
    },
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        if (req.url?.split('?')[0] !== `${base}${fileName}`) return next()
        res.setHeader('Content-Type', 'text/javascript; charset=utf-8')
        res.end(source)
      })
    },
    generateBundle() {
      this.emitFile({ type: 'asset', fileName, source })
    },
    transformIndexHtml(html) {
      return html.replace('<!--theme-boot-->', `<script src="${base}${fileName}"></script>`)
    }
  }
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), ['VITE_', 'ADMS_DEV_UPSTREAM'])
  return {
    base: env.VITE_BASE_PATH || '/',
    resolve: { tsconfigPaths: true },
    server: {
      // 开发服务器和隔离验收只需访问共享协议清单，其他插件及参考源码不对浏览器开放。
      fs: {
        allow: [process.cwd(), fileURLToPath(new URL('../Plugins/ExtraConnection/dbx/catalog.json', import.meta.url))]
      },
      https:
        process.env.ADMS_E2E_SERVER === 'true'
          ? { cert: readFileSync(process.env.ADMS_E2E_TLS_CERT!), key: readFileSync(process.env.ADMS_E2E_TLS_KEY!) }
          : undefined,
      port: Number(env.VITE_APP_PORT || 5173),
      proxy: {
        '/api/v1': {
          target: env.ADMS_DEV_UPSTREAM || 'http://127.0.0.1:18085',
          ws: true,
          configure(proxy) {
            proxy.on('proxyReq', (outgoing, incoming) => {
              // 与部署代理一致，登录来源仅取当前连接的对端地址。
              const address = incoming.socket.remoteAddress
              if (address) outgoing.setHeader('X-Real-IP', address)
              else outgoing.removeHeader('X-Real-IP')
            })
          }
        }
      }
    },
    // preview 继承 server 的 TLS 和同源代理；仅隔离作业注入部署模板的实际 CSP。
    preview:
      process.env.ADMS_E2E_DIST === 'true' && process.env.ADMS_E2E_PREVIEW_CSP
        ? { headers: { 'Content-Security-Policy': process.env.ADMS_E2E_PREVIEW_CSP } }
        : undefined,
    build: {
      assetsDir: staticDirectory,
      license: { fileName: 'licenses/bundled-modules.json' },
      rolldownOptions: {
        output: {
          codeSplitting: {
            groups: [
              {
                // Group lucide-react's per-icon modules into one chunk so `icon-picker` does not
                // fan out ~1,900 individual icon requests when opened alongside `lucide-react/dynamic`.
                name: 'lucide-icons',
                test: /node_modules[\\/]lucide-react[\\/]dist[\\/]esm[\\/]icons[\\/]/
              }
            ]
          }
        }
      }
    },
    plugins: [
      {
        name: 'adms:exclude-reference',
        apply: 'build',
        moduleParsed(module) {
          if (module.id.split(/[\\/]/).some(part => part.toLowerCase() === 'reference')) {
            this.error('前端构建不可引用 Reference 目录')
          }
        }
      },
      {
        name: 'adms:font-licenses',
        apply: 'build',
        generateBundle() {
          // 字体通过 CSS 引入，不一定会出现在 JS 模块清单中。
          for (const name of ['geist', 'noto-sans-sc']) {
            const source = readFileSync(
              new URL(`./node_modules/@fontsource-variable/${name}/LICENSE`, import.meta.url),
              'utf8'
            )
            this.emitFile({ type: 'asset', fileName: `licenses/font-${name}.txt`, source })
          }
        }
      },
      {
        name: 'adms:release-commit',
        apply: 'build',
        transformIndexHtml() {
          const commit = process.env.CI_COMMIT_SHA
          if (commit === undefined) return
          if (!/^[0-9a-f]{40}$/.test(commit)) throw new Error('前端构建提交号无效')
          return [{ tag: 'meta', attrs: { name: 'adms-release-commit', content: commit }, injectTo: 'head' as const }]
        }
      },
      themeBootPlugin(),
      tanstackRouter({ target: 'react', autoCodeSplitting: true }),
      react(),
      tailwindcss()
    ]
  }
})
