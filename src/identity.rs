//! Ephemeral lab certificates and explicitly configured operator-managed identities.
use super::*;
use std::time::SystemTime;
use tokio_rustls::rustls::{
    self,
    pki_types::{CertificateDer, ServerName},
};
use x509_cert::der::Decode;

impl Identity {
    pub(super) fn new(ip: Ipv4Addr) -> Result<Self> {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![ip.to_string()])?;
        Self::from_chain(
            ip,
            vec![cert.der().clone()],
            signing_key.serialize_der(),
            SystemTime::now(),
        )
    }
    pub(super) fn from_chain(
        ip: Ipv4Addr,
        chain: Vec<CertificateDer<'static>>,
        key: Vec<u8>,
        now: SystemTime,
    ) -> Result<Self> {
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
        let leaf = chain
            .first()
            .ok_or_else(|| anyhow::anyhow!("Missing server certificate"))?;
        let name = ServerName::IpAddress(ip.into());
        let parsed = rustls::server::ParsedCertificate::try_from(leaf)?;
        rustls::client::verify_server_name(&parsed, &name)?;
        let mut expires = None;
        for der in &chain {
            let cert = x509_cert::Certificate::from_der(der)?;
            let valid = cert.tbs_certificate().validity();
            let end = valid.not_after.to_system_time();
            ensure!(
                valid.not_before.to_system_time() <= now && now < end,
                "Certificate outside validity period"
            );
            expires = Some(expires.map_or(end, |v: SystemTime| v.min(end)));
        }
        let cert = x509_cert::Certificate::from_der(leaf)?;
        let public = cert
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| anyhow::anyhow!("Unsupported subject key"))?
            .to_vec();
        let fingerprint = format!("{:X}", Sha256::digest(leaf));
        // Match the provider used by the pinned IronRDP rustls-ring backend.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let config = ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        Ok(Self {
            tls: TlsAcceptor::from(std::sync::Arc::new(config)),
            key: public,
            fingerprint,
            expires: expires.unwrap(),
        })
    }
    #[cfg(windows)]
    pub(super) fn configured(ip: Ipv4Addr) -> Result<Self> {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if args.is_empty() {
            return Self::new(ip);
        }
        ensure!(
            args.len() == 2 && args[0] == "--managed-dir",
            "Expected --managed-dir followed by the identity folder"
        );
        let path = std::path::Path::new(&args[1]);
        ensure!(
            path.is_absolute(),
            "Use an absolute certificate folder path"
        );
        let chain = rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(
            path.join("chain.pem"),
        )?))
        .collect::<std::io::Result<Vec<_>>>()?;
        let protected = std::fs::read(path.join("key.dpapi"))?;
        Self::from_chain(ip, chain, unprotect(protected)?, SystemTime::now())
    }
}

#[cfg(windows)]
fn unprotect(mut bytes: Vec<u8>) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    use zeroize::Zeroize;
    ensure!(
        !bytes.is_empty() && bytes.len() <= 65536,
        "Invalid encrypted key size"
    );
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as _,
        pbData: bytes.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        ensure!(
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output
            ) != 0,
            "Cannot unlock the key for this Windows user"
        );
        ensure!(!output.pbData.is_null(), "Empty DPAPI result");
        let slice = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let key = slice.to_vec();
        slice.zeroize();
        LocalFree(output.pbData.cast());
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn name_lifetime_and_key_checks() {
        let ip = Ipv4Addr::LOCALHOST;
        let now = SystemTime::now();
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![ip.to_string()]).unwrap();
        let chain = || {
            rustls_pemfile::certs(&mut cert.pem().as_bytes())
                .collect::<std::io::Result<Vec<_>>>()
                .unwrap()
        };
        let build =
            |addr, time| Identity::from_chain(addr, chain(), signing_key.serialize_der(), time);
        let first = build(ip, now).unwrap();
        assert_eq!(first.key, signing_key.public_key_raw());
        assert_eq!(build(ip, now).unwrap().fingerprint, first.fingerprint);
        assert!(build(Ipv4Addr::new(10, 1, 1, 2), now).is_err());
        assert!(build(ip, SystemTime::UNIX_EPOCH).is_err());
        assert!(build(ip, first.expires).is_err());
        assert!(Identity::from_chain(
            ip,
            chain(),
            rcgen::KeyPair::generate().unwrap().serialize_der(),
            now
        )
        .is_err());
        assert!(Identity::from_chain(ip, vec![], vec![], now).is_err());
    }
}
