import { createHash, type X509Certificate } from 'node:crypto'

/** 仅从公有证书生成 Chromium 的 SPKI 例外，不读取私钥或修改系统信任库。 */
export function certificatePin(certificate: X509Certificate) {
  const key = certificate.publicKey.export({ type: 'spki', format: 'der' })
  return createHash('sha256').update(key).digest('base64')
}
