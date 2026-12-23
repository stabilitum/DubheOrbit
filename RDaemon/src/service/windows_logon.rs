//! 仅在写入时解包 PKCS#12；数据库沿用加密私钥列，不保存文件口令。
use crate::error::AppError;
use base64::{Engine, engine::general_purpose::STANDARD};
use openssl::pkcs12::Pkcs12;

pub(super) fn prepare_secrets(
    mode: &str,
    previous: Option<&str>,
    password: Option<String>,
    key: Option<String>,
) -> Result<(Option<String>, Option<String>), AppError> {
    let invalid =
        || AppError::BadRequest("请选择包含匹配 RSA 私钥的 PFX/P12 证书，并检查文件口令".into());
    if mode != "certificate" {
        if previous == Some("certificate") {
            if mode == "private_key" && key.as_deref().unwrap_or_default().is_empty()
                || mode != "private_key" && password.as_deref().unwrap_or_default().is_empty()
            {
                return Err(AppError::BadRequest(
                    "切换证书登录方式时必须提供新凭据".into(),
                ));
            }
            return Ok((password, Some(key.unwrap_or_default())));
        }
        if mode == "negotiate"
            && (previous != Some("negotiate") && previous != Some("password") || password.is_some())
            && password.as_deref().unwrap_or_default().is_empty()
        {
            return Err(AppError::BadRequest("域账户密码不能为空".into()));
        }
        return Ok((password, key));
    }
    if previous == Some(mode) && key.is_none() && password.is_none() {
        return Ok((None, None));
    }
    let encoded = key
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= 65536)
        .ok_or_else(invalid)?;
    let pass = password.as_deref().unwrap_or_default();
    if pass.contains('\0') || pass.len() > 1024 {
        return Err(invalid());
    }
    let der = STANDARD.decode(encoded).map_err(|_| invalid())?;
    let parsed = Pkcs12::from_der(&der)
        .and_then(|p| p.parse2(pass))
        .map_err(|_| invalid())?;
    let cert = parsed.cert.ok_or_else(invalid)?;
    let private = parsed.pkey.ok_or_else(invalid)?;
    if private.rsa().is_err()
        || !cert
            .public_key()
            .map_err(|_| invalid())?
            .public_eq(&private)
    {
        return Err(invalid());
    }
    let pem = String::from_utf8(cert.to_pem().map_err(|_| invalid())?).map_err(|_| invalid())?;
    let secret = String::from_utf8(private.private_key_to_pem_pkcs8().map_err(|_| invalid())?)
        .map_err(|_| invalid())?;
    // guacd 对单个握手参数最多接受 8192 个字符；PEM 仅包含 ASCII。
    if pem.len() > 8192 || secret.len() > 8192 {
        return Err(AppError::BadRequest("证书或私钥超过 RDP 握手限制".into()));
    }
    let bundle = serde_json::to_string(&(pem, secret)).map_err(AppError::internal_from)?;
    Ok((Some(String::new()), Some(bundle)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        asn1::Asn1Time,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{X509, X509NameBuilder},
    };

    #[test]
    fn import_checks_bundle_and_password_and_does_not_persist_password() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "ADMS test").unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = cert.build();
        let bundle = Pkcs12::builder()
            .name("test")
            .pkey(&key)
            .cert(&cert)
            .build2("test-pass")
            .unwrap();
        let encoded = STANDARD.encode(bundle.to_der().unwrap());
        assert!(
            prepare_secrets(
                "certificate",
                None,
                Some("wrong".into()),
                Some(encoded.clone())
            )
            .is_err()
        );
        let (password, material) =
            prepare_secrets("certificate", None, Some("test-pass".into()), Some(encoded)).unwrap();
        assert_eq!(password.as_deref(), Some(""));
        let (cert, key): (String, String) = serde_json::from_str(&material.unwrap()).unwrap();
        assert!(
            X509::from_pem(cert.as_bytes())
                .unwrap()
                .public_key()
                .unwrap()
                .public_eq(&PKey::private_key_from_pem(key.as_bytes()).unwrap())
        );
        assert!(prepare_secrets("certificate", None, None, Some("not a PFX".into())).is_err());
        assert!(prepare_secrets("negotiate", Some("certificate"), None, None).is_err());
        assert_eq!(
            prepare_secrets(
                "password",
                Some("certificate"),
                Some("replacement".into()),
                None
            )
            .unwrap()
            .1
            .as_deref(),
            Some("")
        );
    }
}
