//! Share the Go autocert cache layout between TCP, QUIC and rolling upgrades.
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use rcgen::{
    CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256,
};
use rustls::{
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use tokio::time::{sleep, timeout};
use x509_parser::parse_x509_certificate;

#[derive(Debug)]
struct Certificate {
    key: Arc<CertifiedKey>,
    renew: i64,
    expires: i64,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn decode(name: &str, pem: &[u8]) -> Result<Certificate> {
    let chain = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(pem)?;
    let key = CertifiedKey::from_der(chain, key, &aws_lc_rs::default_provider())?;
    let leaf = key.end_entity_cert()?;
    rustls::client::verify_server_name(
        &rustls::server::ParsedCertificate::try_from(leaf)?,
        &name.try_into()?,
    )?;
    let (_, parsed) =
        parse_x509_certificate(leaf).map_err(|_| anyhow::anyhow!("invalid certificate"))?;
    let start = parsed.validity().not_before.timestamp();
    let expires = parsed.validity().not_after.timestamp();
    Ok(Certificate {
        key: Arc::new(key),
        renew: expires - (expires - start) / 3,
        expires,
    })
}

#[derive(Debug, Default)]
pub struct Certificates {
    // Index 0 is ECDSA, index 1 is the RSA fallback for older TLS clients.
    keys: RwLock<HashMap<String, [Option<Certificate>; 2]>>,
    challenge: RwLock<Option<(String, String)>>,
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let keys = self.keys.read().unwrap();
        let pair = keys.get(hello.server_name()?)?;
        pair.iter()
            .flatten()
            .find(|cert| {
                cert.expires > now()
                    && cert
                        .key
                        .key
                        .choose_scheme(hello.signature_schemes())
                        .is_some()
            })
            .map(|cert| cert.key.clone())
    }
}

struct Entry {
    name: String,
    path: PathBuf,
    rsa: bool,
    export: bool,
}

impl Certificates {
    pub fn load(
        dir: PathBuf,
        names: Vec<String>,
        proxies: Vec<String>,
        acme: bool,
    ) -> Result<Arc<Self>> {
        fs::create_dir_all(&dir)?;
        let certs = Arc::new(Self::default());
        let mut entries = Vec::new();
        for name in names.into_iter().chain(proxies.iter().cloned()) {
            rustls::pki_types::DnsName::try_from(name.as_str())?;
            for rsa in [false, true] {
                let path = dir.join(if rsa {
                    format!("{name}+rsa")
                } else {
                    name.clone()
                });
                if path.try_exists()? {
                    let pem = fs::read(&path)?;
                    let cert = decode(&name, &pem).with_context(|| format!("reading {path:?}"))?;
                    certs.keys.write().unwrap().entry(name.clone()).or_default()[rsa as usize] =
                        Some(cert);
                }
                entries.push(Entry {
                    name: name.clone(),
                    path,
                    rsa,
                    export: proxies.contains(&name),
                });
            }
        }
        if acme {
            tokio::spawn(certs.clone().maintain(dir, entries));
        }
        Ok(certs)
    }

    pub fn challenge(&self, token: &str) -> Option<String> {
        self.challenge
            .read()
            .unwrap()
            .as_ref()
            .filter(|(t, _)| t == token)
            .map(|(_, value)| value.clone())
    }

    async fn maintain(self: Arc<Self>, dir: PathBuf, entries: Vec<Entry>) {
        let account = tokio::sync::OnceCell::new();
        loop {
            for entry in &entries {
                let due = self
                    .keys
                    .read()
                    .unwrap()
                    .get(&entry.name)
                    .and_then(|pair| pair[entry.rsa as usize].as_ref())
                    .is_none_or(|cert| cert.renew <= now());
                if !due {
                    continue;
                }
                let renew = async {
                    let account = account.get_or_try_init(|| load_account(&dir)).await?;
                    self.issue(account, entry).await
                };
                let result = timeout(Duration::from_secs(180), renew).await;
                *self.challenge.write().unwrap() = None;
                match result {
                    Ok(Ok(())) => eprintln!("Renewed {:?}", entry.path),
                    Ok(Err(err)) => eprintln!("ACME {:?}: {err:#}", entry.path),
                    Err(_) => eprintln!("ACME {:?} timed out", entry.path),
                }
            }
            sleep(Duration::from_secs(3600)).await;
        }
    }

    async fn issue(&self, account: &Account, entry: &Entry) -> Result<()> {
        let name = &entry.name;
        let mut order = account
            .new_order(&NewOrder::new(&[Identifier::Dns(name.clone())]))
            .await?;
        let mut auths = order.authorizations();
        while let Some(auth) = auths.next().await {
            let mut auth = auth?;
            if auth.status == AuthorizationStatus::Valid {
                continue;
            }
            ensure!(
                auth.status == AuthorizationStatus::Pending,
                "invalid authorization"
            );
            let mut challenge = auth
                .challenge(ChallengeType::Http01)
                .context("no HTTP-01 challenge")?;
            *self.challenge.write().unwrap() = Some((
                challenge.token.clone(),
                challenge.key_authorization().as_str().into(),
            ));
            challenge.set_ready().await?;
        }
        ensure!(
            order.poll_ready(&RetryPolicy::default()).await? == OrderStatus::Ready,
            "order not ready"
        );
        let mut params = CertificateParams::new(vec![name.clone()])?;
        params.distinguished_name = DistinguishedName::new();
        let alg = if entry.rsa {
            &PKCS_RSA_SHA256
        } else {
            &PKCS_ECDSA_P256_SHA256
        };
        let key = tokio::task::spawn_blocking(move || KeyPair::generate_for(alg)).await??;
        order
            .finalize_csr(params.serialize_request(&key)?.der())
            .await?;
        let chain = order.poll_certificate(&RetryPolicy::default()).await?;
        let key = key.serialize_pem();
        let bundle = format!("{key}{chain}");
        let cert = decode(name, bundle.as_bytes())?;
        write(&entry.path, bundle.as_bytes(), 0o600)?;
        self.keys.write().unwrap().entry(name.clone()).or_default()[entry.rsa as usize] =
            Some(cert);
        if entry.export {
            write(
                &entry.path.with_file_name(format!("{name}.key")),
                key.as_bytes(),
                0o600,
            )?;
            write(
                &entry.path.with_file_name(format!("{name}.crt")),
                chain.as_bytes(),
                0o644,
            )?;
        }
        Ok(())
    }
}

async fn load_account(dir: &Path) -> Result<Account> {
    let path = dir.join("acme-account.json");
    let builder = Account::builder()?;
    if path.try_exists()? {
        return Ok(builder
            .from_credentials(serde_json::from_slice(&fs::read(path)?)?)
            .await?);
    }
    let (account, credentials) = builder
        .create(
            &NewAccount {
                contact: &[],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            LetsEncrypt::Production.url().into(),
            None,
        )
        .await?;
    write(&path, &serde_json::to_vec(&credentials)?, 0o600)?;
    Ok(account)
}

fn write(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let temp = path.with_added_extension("tmp");
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(mode)
        .open(&temp)?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::rename(temp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn autocert_bundle_matches_sni() {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["ident.me".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let pem = format!("{}{}", key.serialize_pem(), cert.pem());
        let leaf = decode("ident.me", pem.as_bytes()).unwrap();
        assert!(leaf.renew < leaf.expires);
        assert!(decode("tnedi.me", pem.as_bytes()).is_err());
    }
}
