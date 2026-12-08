//! Local CA and per-host leaf certificate generation.

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub struct Ca {
    dir: PathBuf,
    cert_pem: String,
    issuer: Mutex<Issuer<'static, KeyPair>>,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

fn generate_pair() -> Option<(String, String, Issuer<'static, KeyPair>)> {
    let key_pair = KeyPair::generate().ok()?;
    let mut params = CertificateParams::new(Vec::new()).ok()?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "Furtex Local CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Furtex Inspector");
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let cert = params.self_signed(&key_pair).ok()?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    let issuer = Issuer::new(params, key_pair);
    Some((cert_pem, key_pem, issuer))
}

fn write_pair(dir: &Path, cert_pem: &str, key_pem: &str) {
    let _ = std::fs::create_dir_all(dir);
    for (name, data) in [("ca.cert.pem", cert_pem), ("ca.key.pem", key_pem)] {
        if let Err(e) = std::fs::write(dir.join(name), data) {
            tracing::warn!("writing {name} failed: {e}");
        }
    }
}

fn load_pair(dir: &Path) -> Option<Issuer<'static, KeyPair>> {
    let cert_pem = std::fs::read_to_string(dir.join("ca.cert.pem")).ok()?;
    let key_pem = std::fs::read_to_string(dir.join("ca.key.pem")).ok()?;
    if cert_pem.trim().is_empty() || key_pem.trim().is_empty() {
        return None;
    }
    let key = KeyPair::from_pem(&key_pem).ok()?;
    Issuer::from_ca_cert_pem(&cert_pem, key).ok()
}

impl Ca {
    /// Load the CA from `<data_dir>/ca`, generating it when absent or broken.
    pub fn load_or_generate(data_dir: &Path) -> Arc<Ca> {
        let dir = data_dir.join("ca");
        if let Some(issuer) = load_pair(&dir) {
            let cert_pem = std::fs::read_to_string(dir.join("ca.cert.pem")).unwrap_or_default();
            return Arc::new(Ca {
                dir,
                cert_pem,
                issuer: Mutex::new(issuer),
                cache: Mutex::new(HashMap::new()),
            });
        }
        let Some((cert_pem, key_pem, issuer)) = generate_pair() else {
            // Ephemeral CA: proxying keeps working, the certificate just is not on disk.
            let (cert_pem, _key, issuer) = generate_pair().expect("CA key generation failed");
            return Arc::new(Ca {
                dir,
                cert_pem,
                issuer: Mutex::new(issuer),
                cache: Mutex::new(HashMap::new()),
            });
        };
        write_pair(&dir, &cert_pem, &key_pem);
        Arc::new(Ca {
            dir,
            cert_pem,
            issuer: Mutex::new(issuer),
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn leaf(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        let host = if host.is_empty() { "localhost" } else { host };
        if let Some(hit) = self.cache.lock().unwrap().get(host) {
            return Some(hit.clone());
        }
        let issuer = self.issuer.lock().unwrap();
        let mut params = CertificateParams::new(vec![host.to_string()]).ok()?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key_pair = KeyPair::generate().ok()?;
        let cert = params.signed_by(&key_pair, &issuer).ok()?;
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der).ok()?;
        let certified = Arc::new(CertifiedKey::new(vec![cert.der().clone()], signing_key));
        self.cache
            .lock()
            .unwrap()
            .insert(host.to_string(), certified.clone());
        Some(certified)
    }

    /// Fresh rustls server config with ALPN h2 + http/1.1.
    pub fn server_config(self: &Arc<Self>) -> Arc<ServerConfig> {
        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(self.clone());
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(cfg)
    }
}

impl ResolvesServerCert for Ca {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.leaf(hello.server_name().unwrap_or("localhost"))
    }
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ca").field("dir", &self.dir).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_issues_leaves() {
        let dir = std::env::temp_dir().join(format!("furtex-ca-{}", crate::auth::random_id()));
        let ca = Ca::load_or_generate(&dir);
        assert!(ca.pem().contains("BEGIN CERTIFICATE"));
        assert!(ca.leaf("example.test").is_some());
        assert!(ca.leaf("example.test").is_some(), "cached");
        assert!(ca.leaf("other.test").is_some());
        let config = ca.server_config();
        assert_eq!(config.alpn_protocols.len(), 2);
        // Reloading the same directory yields the same CA.
        let again = Ca::load_or_generate(&dir);
        assert_eq!(again.pem(), ca.pem());
        std::fs::remove_dir_all(&dir).ok();
    }
}
