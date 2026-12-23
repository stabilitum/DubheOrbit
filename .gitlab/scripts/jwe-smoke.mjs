import crypto from "node:crypto"
import { readFileSync } from "node:fs"

const requestId = crypto.randomUUID()
const payload = JSON.parse(readFileSync(0, "utf8"))
const key = payload?.data
if (!key?.jwk || key.algorithm !== "ECDH-ES" || key.encryption !== "A256GCM") {
  throw new Error("JWE 公钥响应不符合协议")
}

const enc = new TextEncoder()
const b64 = bytes => Buffer.from(bytes).toString("base64url")
const u32 = value => {
  const bytes = new Uint8Array(4)
  new DataView(bytes.buffer).setUint32(0, value, false)
  return bytes
}
const prefixed = value => new Uint8Array([...u32(value.length), ...value])
const concat = parts => new Uint8Array(parts.reduce((n, part) => n + part.length, 0))
const concatParts = parts => {
  const output = concat(parts)
  let offset = 0
  for (const part of parts) {
    output.set(part, offset)
    offset += part.length
  }
  return output
}

const recipient = await crypto.webcrypto.subtle.importKey(
  "jwk", key.jwk, { name: "ECDH", namedCurve: "P-256" }, false, []
)
const ephemeral = await crypto.webcrypto.subtle.generateKey(
  { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
)
const shared = await crypto.webcrypto.subtle.deriveBits(
  { name: "ECDH", public: recipient }, ephemeral.privateKey, 256
)
const otherInfo = concatParts([prefixed(enc.encode("A256GCM")), u32(0), u32(0), u32(256)])
const cek = await crypto.webcrypto.subtle.importKey(
  "raw", await crypto.webcrypto.subtle.digest("SHA-256", concatParts([u32(1), new Uint8Array(shared), otherInfo])),
  "AES-GCM", false, ["encrypt"]
)
const ephemeralJwk = await crypto.webcrypto.subtle.exportKey("jwk", ephemeral.publicKey)
const protectedHeader = b64(enc.encode(JSON.stringify({
  alg: "ECDH-ES", enc: "A256GCM", kid: key.kid, typ: "JWE", cty: "application/json",
  epk: { kty: ephemeralJwk.kty, crv: ephemeralJwk.crv, x: ephemeralJwk.x, y: ephemeralJwk.y }
})))
const now = Math.trunc(Date.now() / 1000)
const body = enc.encode(JSON.stringify({
  version: 1, kid: key.kid, iat: now, exp: now + key.maxAgeSeconds,
  nonce: b64(crypto.randomBytes(32)), requestId, method: "POST", path: "/auth/login",
  body: { tenantCode: "SYSADMIN", username: "__jwe_smoke_probe__", password: "__jwe_smoke_probe__", code: "0000", captchaId: "__jwe_smoke_probe__" }
}))
const iv = crypto.randomBytes(12)
const encrypted = new Uint8Array(await crypto.webcrypto.subtle.encrypt(
  { name: "AES-GCM", iv, additionalData: enc.encode(protectedHeader), tagLength: 128 }, cek, body
))
const compact = `${protectedHeader}..${b64(iv)}.${b64(encrypted.slice(0, -16))}.${b64(encrypted.slice(-16))}`
process.stdout.write(JSON.stringify({ requestId, compact }))
