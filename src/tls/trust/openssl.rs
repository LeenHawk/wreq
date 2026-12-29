//! OpenSSL view of a [`CertStore`](super::CertStore).
//!
//! BoringSSL objects cannot cross into OpenSSL, so the store's inputs are recorded in neutral form
//! and replayed when an OpenSSL client is built.

use std::{net::IpAddr, sync::OnceLock};

use openssl::x509::{
    X509,
    store::{X509Store, X509StoreBuilder},
};

use crate::{Error, Result};

/// The inputs a certificate store was built from.
#[derive(Default)]
pub struct Roots {
    pub(super) der: Vec<Vec<u8>>,
    pub(super) default_paths: bool,
    pub(in crate::tls) verify_host: Option<String>,
    pub(in crate::tls) verify_ip: Option<IpAddr>,
    parsed: OnceLock<Vec<X509>>,
}

impl Roots {
    /// Builds an OpenSSL store. Certificates are parsed once; stores only reference them.
    pub fn store(&self) -> Result<X509Store> {
        let certs = match self.parsed.get() {
            Some(certs) => certs,
            None => {
                let certs = self
                    .der
                    .iter()
                    .map(|der| X509::from_der(der))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(Error::tls)?;
                self.parsed.get_or_init(|| certs)
            }
        };

        let mut store = X509StoreBuilder::new().map_err(Error::tls)?;
        for cert in certs {
            store.add_cert(cert.clone()).map_err(Error::tls)?;
        }
        if self.default_paths {
            store.set_default_paths().map_err(Error::tls)?;
        }
        Ok(store.build())
    }
}
