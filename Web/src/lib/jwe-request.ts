const JWE_VERSION = 1
const JWE_ALGORITHM = 'ECDH-ES'
const JWE_ENCRYPTION = 'A256GCM'
const JSON_CONTENT_TYPE = 'application/json'
const GCM_TAG_BYTES = 16
const KEY_CACHE_MILLIS = 30_000

interface JwePublicKeyResponse {
  code: number
  data: {
    version: number
    algorithm: string
    encryption: string
    kid: string
    maxAgeSeconds: number
    jwk: JsonWebKey & { kid?: string }
  }
}

interface CachedKey {
  value: JwePublicKeyResponse['data']
  expiresAt: number
}

let keyCache: CachedKey | null = null
let keyPromise: Promise<JwePublicKeyResponse['data']> | null = null
function base64Url(bytes: Uint8Array): string {
  let binary = ''
  bytes.forEach(byte => (binary += String.fromCharCode(byte)))
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
}

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value)
}

function uint32(value: number): Uint8Array {
  const output = new Uint8Array(4)
  new DataView(output.buffer).setUint32(0, value, false)
  return output
}

function lengthPrefixed(value: Uint8Array): Uint8Array {
  const output = new Uint8Array(4 + value.length)
  output.set(uint32(value.length), 0)
  output.set(value, 4)
  return output
}

function concat(parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let offset = 0
  parts.forEach(part => {
    output.set(part, offset)
    offset += part.length
  })
  return output
}

/** WebCrypto 的严格 DOM 定义只接受 ArrayBuffer，复制以排除 SharedArrayBuffer 视图。 */
function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)
  return copy.buffer
}

async function concatKdf(sharedSecret: ArrayBuffer): Promise<ArrayBuffer> {
  const otherInfo = concat([lengthPrefixed(utf8(JWE_ENCRYPTION)), uint32(0), uint32(0), uint32(256)])
  return crypto.subtle.digest('SHA-256', toArrayBuffer(concat([uint32(1), new Uint8Array(sharedSecret), otherInfo])))
}

function validatePublicKey(key: JwePublicKeyResponse['data']): void {
  const validKid = /^[\w-]{16,128}$/u.test(key.kid)
  if (
    key.version !== JWE_VERSION ||
    key.algorithm !== JWE_ALGORITHM ||
    key.encryption !== JWE_ENCRYPTION ||
    !validKid ||
    key.jwk.kty !== 'EC' ||
    key.jwk.crv !== 'P-256' ||
    key.jwk.kid !== key.kid ||
    key.jwk.alg !== JWE_ALGORITHM ||
    typeof key.jwk.x !== 'string' ||
    typeof key.jwk.y !== 'string' ||
    key.jwk.d !== undefined
  ) {
    throw new Error('服务端加密公钥无效')
  }
}

export async function fetchPublicKey(): Promise<JwePublicKeyResponse['data']> {
  if (keyCache && keyCache.expiresAt > Date.now()) return keyCache.value
  if (!keyPromise) {
    keyPromise = (async () => {
      const response = await fetch('/api/v1/public/jwe-key', {
        redirect: 'error',
        signal: AbortSignal.timeout(10000),
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { Accept: JSON_CONTENT_TYPE }
      })
      if (!response.ok) throw new Error('无法获取请求加密公钥')
      const payload = (await response.json()) as JwePublicKeyResponse
      if (payload.code !== 0) throw new Error('无法获取请求加密公钥')
      validatePublicKey(payload.data)
      keyCache = { value: payload.data, expiresAt: Date.now() + KEY_CACHE_MILLIS }
      return payload.data
    })().finally(() => {
      keyPromise = null
    })
  }
  return keyPromise
}

/** 使用浏览器 WebCrypto 创建与 RDaemon 互操作的 ECDH-ES+A256GCM Compact JWE。 */
export async function encryptRequestBody(
  body: unknown,
  binding: { method: string; path: string; requestId: string },
  key: JwePublicKeyResponse['data']
): Promise<string> {
  const recipient = await crypto.subtle.importKey('jwk', key.jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
  const ephemeral = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
  const sharedSecret = await crypto.subtle.deriveBits({ name: 'ECDH', public: recipient }, ephemeral.privateKey, 256)
  const cek = await crypto.subtle.importKey('raw', await concatKdf(sharedSecret), 'AES-GCM', false, ['encrypt'])
  const ephemeralJwk = await crypto.subtle.exportKey('jwk', ephemeral.publicKey)
  const protectedHeader = base64Url(
    utf8(
      JSON.stringify({
        alg: JWE_ALGORITHM,
        enc: JWE_ENCRYPTION,
        kid: key.kid,
        typ: 'JWE',
        cty: JSON_CONTENT_TYPE,
        epk: {
          kty: ephemeralJwk.kty,
          crv: ephemeralJwk.crv,
          x: ephemeralJwk.x,
          y: ephemeralJwk.y
        }
      })
    )
  )
  const now = Math.trunc(Date.now() / 1000)
  const nonce = base64Url(crypto.getRandomValues(new Uint8Array(32)))
  const plaintext = utf8(
    JSON.stringify({
      version: JWE_VERSION,
      kid: key.kid,
      iat: now,
      exp: now + key.maxAgeSeconds,
      nonce,
      requestId: binding.requestId,
      method: binding.method,
      path: binding.path,
      body: body ?? {}
    })
  )
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: toArrayBuffer(utf8(protectedHeader)),
        tagLength: 128
      },
      cek,
      toArrayBuffer(plaintext)
    )
  )
  const ciphertext = encrypted.slice(0, -GCM_TAG_BYTES)
  const tag = encrypted.slice(-GCM_TAG_BYTES)
  return `${protectedHeader}..${base64Url(iv)}.${base64Url(ciphertext)}.${base64Url(tag)}`
}
