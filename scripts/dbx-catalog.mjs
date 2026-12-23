import { createHash } from "node:crypto"
import { readFileSync, readdirSync, writeFileSync } from "node:fs"
import { resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { createRequire } from "node:module"
const { parse } = createRequire(new URL("./dbx-catalog-tools/package.json", import.meta.url))("yaml")

// 只从固定快照生成。更新快照后必须审查能力变化，实测状态不能从 DBX 继承。
const root = fileURLToPath(new URL("../Plugins/ExtraConnection/dbx/", import.meta.url))
const upstream = resolve(root, "upstream")
const source = resolve(upstream, "connection-types")
const fingerprint = createHash("sha256")
function read(path) {
  const text = readFileSync(resolve(upstream, path), "utf8").replace(/\r\n/g, "\n")
  fingerprint.update(path).update("\0").update(text).update("\0")
  return text
}
const version = read("version.txt").trim()
const versions = JSON.parse(read("agent-versions.json"))
const types = new Map()
for (const file of readdirSync(source).filter(f => f.endsWith(".yaml")).sort()) {
  const t = parse(read(`connection-types/${file}`))
  if (file !== `${t.dbType}.yaml` || types.has(t.dbType) || t.schemaVersion !== 1) throw new Error(`无效类型：${file}`)
  types.set(t.dbType, t)
}
const { profiles, schemaVersion } = parse(read("connection-types/profiles/catalog.yaml"))
const ids = new Set()
if (schemaVersion !== 1) throw new Error("未知的目录版本")
const parameters = {
  redis: { database: "数据库编号" }, mysql: { database: "数据库名" }, postgres: { database: "数据库名" },
  oracle: { serviceName: "服务名" }, mongodb: { database: "数据库名", authSource: "认证库" },
  sqlserver: { database: "数据库名" },
  snowflake: { account: "账户标识", warehouse: "仓库", database: "数据库名", schema: "模式名" }
}
const engines = JSON.parse(readFileSync(resolve(root, "engines.json"), "utf8"))
// 同一导入流量经过代理和控制面；最大合法厂商包必须在各层的精确路径限额内。
const importLimit = 7 * 1024 * 1024
for (const [family, spec] of Object.entries(engines)) {
  if (spec.distribution === "admin_import" && (!Number.isSafeInteger(spec.size) || spec.size <= 0 || spec.size + 65536 > importLimit || !/^[0-9a-f]{64}$/.test(spec.sha256))) throw new Error(`离线导入清单超过接口限额或摘要无效：${family}`)
}
for (const [path, prefix] of [["../.gitlab/webserver/adms-nginx.conf.template", "__API_PREFIX__"], ["./nginx/adms-v1.conf.template", "/api/v1"]]) {
  const source = readFileSync(new URL(path, import.meta.url), "utf8")
  const block = source.split(`location = ${prefix}/system/settings/database-connections/drivers {`)[1]?.split("}")[0]
  if (!block?.includes(`client_max_body_size ${importLimit};`)) throw new Error(`驱动导入代理限额不一致：${path}`)
}
const apache = readFileSync(new URL("../.gitlab/webserver/adms-apache-tls.conf.template", import.meta.url), "utf8")
if (!apache.split('<LocationMatch "^__API_PREFIX__/system/settings/database-connections/drivers$">')[1]?.split("</LocationMatch>")[0]?.includes(`LimitRequestBody ${importLimit}`)) throw new Error("Apache 驱动导入限额不一致")
const executors = new Map(Object.entries(engines).flatMap(([family, e]) => e.profiles.map(id => [id, { family, ...e }])))
const sqlOperations = ["test_connection", "schemas", "tables", "columns", "query", "next", "release", "begin", "commit", "rollback", "cancel"]
function profileOperations(spec, profile) {
  return spec ? [...(spec.operations ?? sqlOperations), ...(spec.profileOperations?.[profile] ?? [])] : []
}
// 验收单由测试人员依据真实 ADMS 设备链路填写；同一驱动下的预设不得互相继承。
const evidence = JSON.parse(readFileSync(resolve(root, "acceptance.json"), "utf8"))
if (evidence.schemaVersion !== 1 || !Array.isArray(evidence.records)) throw new Error("验收清单格式无效")
const accepted = new Map()
for (const record of evidence.records) {
  const spec = executors.get(record.profile)
  const operations = profileOperations(spec, record.profile)
  const required = ["registration", "authentication", "browse", "execute"]
  if (operations.some(op => ["commit", "update", "insert", "createkey", "kvcreate"].includes(op))) required.push("write")
  if (operations.includes("cancel")) required.push("cancel")
  if (operations.some(op => ["next", "documents", "keys", "couchfind", "kvlist"].includes(op))) required.push("pagination")
  if (operations.includes("release")) required.push("cursor_release")
  if (operations.includes("rollback")) required.push("rollback_on_close")
  if (!spec || accepted.has(record.profile) || record.driverVersion !== spec.version || record.dbxVersion !== version
      || !Number.isSafeInteger(record.evidenceJob) || record.evidenceJob < 1 || !/^[a-f0-9]{40}$/.test(record.commit ?? "")
      || typeof record.serverVersion !== "string" || !record.serverVersion.trim() || record.serverVersion.length > 100
      || !Array.isArray(record.passed) || required.some(k => !record.passed.includes(k))) {
    throw new Error(`真实实例验收单无效或驱动版本已变化：${record.profile}`)
  }
  accepted.set(record.profile, record)
}
const entries = profiles.filter(p => executors.has(p.id)).map((p) => {
  const t = types.get(p.dbType)
  if (!t || ids.has(p.id) || !/^[a-z0-9][a-z0-9_-]*$/.test(p.id) || !Number.isInteger(p.port) || p.port < 0 || p.port > 65535) throw new Error(`无效预设：${p.id}`)
  ids.add(p.id)
  const override = t.driverProfiles?.find(d => d.profile === p.id)
  const driver = override?.packageKey ?? override?.agentKey ?? t.agentKey ?? t.dbType
  const file = ["sqlite", "duckdb", "access"].includes(t.dbType)
  const restricted = file || ["jdbc", "jdbcx"].includes(p.id)
  const reason = file ? "本地文件模式未开放" : ["jdbc", "jdbcx"].includes(p.id) ? "不接受自定义驱动路径和连接串" : "执行驱动尚未随包启用"
  const executor = executors.get(p.id)
  const entry = { executor: executor?.family ?? null, distribution: executor?.distribution ?? null, requiredVersion: executor?.version ?? null, installedVersion: executor?.distribution === "admin_import" ? null : executor?.version ?? null, id: p.id, label: p.pickerLabel || p.label, dbType: t.dbType, category: p.category ?? "other", port: p.port, defaultUser: p.user ?? "", defaultHost: p.host ?? "", upstreamParameters: p.urlParams ?? "", parameters: Object.entries(parameters[t.dbType] ?? {}).map(([key, label]) => ({ key, label })), driver, driverVersion: versions[driver] ?? null, runtime: override?.agentKey ? "agent" : t.runtimeMode, dialect: t.dialect ?? null, upstreamLevel: t.supportLevel, upstreamOperations: Object.keys(t.capabilities ?? {}).filter(k => t.capabilities[k] === true).sort(), networkOnly: !restricted, status: restricted ? "unavailable" : executor && executor.distribution !== "admin_import" ? "adapted" : "missing_driver", reason: executor?.distribution === "admin_import" ? "需管理员导入固定版本的厂商驱动；尚未通过真实实例验证" : executor?.agent === "redis" ? "已适配单机 TLS 认证、键扫描、TTL、单键只读命令、字符串分段读取与新建；尚未通过真实实例验证" : executor?.agent === "mongo" ? (p.id === "mongodb" ? "已适配认证、集合浏览、文档分页、插入和条件替换；尚未通过真实实例验证" : "已适配认证、集合浏览、文档分页与插入；旧版不提供条件替换，尚未通过真实实例验证") : executor ? "已适配试连、对象浏览、查询分页、事务和取消；尚未通过真实实例验证" : reason, operations: profileOperations(executor, p.id), verified: accepted.has(p.id) }
  if (entry.verified) entry.reason = entry.reason.replace("；尚未通过真实实例验证", "").replace("，尚未通过真实实例验证", "") + "；已通过该预设真实实例验证"
  return entry
})
for (const id of executors.keys()) if (!ids.has(id)) throw new Error(`未登记的执行器：${id}`)
const baseTypes = [...types.values()].filter(t => entries.some(p => p.dbType === t.dbType)).map(t => ({ id: t.dbType, label: t.label, runtime: t.runtimeMode, profiles: entries.filter(p => p.dbType === t.dbType).map(p => p.id) }))
const catalog = { schemaVersion: 1, version, sha256: fingerprint.digest("hex"), typeCount: baseTypes.length, profileCount: entries.length, baseTypes, profiles: entries }
if (version !== "0.6.75" || catalog.sha256 !== "d059b27cfb1d13d7b5060362631b573cae53cf81f291eb3328c02bb1017892f4" || types.size !== 88 || profiles.length !== 110 || entries.length !== 8) throw new Error("DBX 快照已变化，请逐项审核预设、操作能力与迁移后更新基准")
if (executors.size !== Object.values(engines).reduce((sum, e) => sum + e.profiles.length, 0)) throw new Error("一个预设不能绑定多个执行器")
const target = resolve(root, "catalog.json")
const text = `${JSON.stringify(catalog, null, 2)}\n`
if (process.argv.includes("--write")) writeFileSync(target, text)
else if (readFileSync(target, "utf8").replace(/\r\n/g, "\n") !== text) throw new Error("连接目录与固定快照不符")

const coverageFile = resolve(root, "coverage.tsv")
function executionRuntime(spec) {
  if (!spec) return "—"
  return ["jdbc", "vendor-jdbc", "mongo"].includes(spec.agent) ? "随包 Java 21" : "Go 子进程"
}
const coverage = [["预设", "标识", "类型", "执行器", "版本", "发布状态", "真实实例", "验收作业", "端口", "执行运行时", "工作台操作", "说明"], ...entries.map(p => [
  p.label, p.id, p.dbType, p.executor ?? "—", p.requiredVersion ?? "—",
  p.status === "unavailable" ? "未开放" : p.distribution === "admin_import" ? "需离线导入" : p.status === "adapted" ? "已适配" : "缺少驱动",
  p.verified ? "已实测" : "未实测", accepted.get(p.id)?.evidenceJob ?? "—", p.port || "—", executionRuntime(executors.get(p.id)), p.operations.join(", ") || "—", p.reason
])].map(row => row.join("\t")).join("\n") + "\n"
if (process.argv.includes("--write")) writeFileSync(coverageFile, coverage)
else if (readFileSync(coverageFile, "utf8").replace(/\r\n/g, "\n") !== coverage) throw new Error("连接覆盖表与目录不符")

// FK 迁移保留历史值，所有当前可登记的项必须已经进入协议表。
const migration = readFileSync(new URL("./sql/20261129_database_profiles.postgres.sql", import.meta.url), "utf8")
const seeded = new Set([...migration.matchAll(/\('db:([a-z0-9_-]+)'\)/g)].map(m => m[1]))
if (entries.some(p => seeded.has(p.id) !== p.networkOnly) || seeded.size !== entries.filter(p => p.networkOnly).length) throw new Error("数据库迁移与连接目录不一致")
