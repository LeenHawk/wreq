use std::{net::IpAddr, sync::Arc};

use btls::{
    error::ErrorStack,
    x509::{
        store::{X509Store, X509StoreBuilder},
        verify::X509CheckFlags,
    },
};

use super::{
    Certificate, CertificateInput,
    parse::{filter_map_certs, parse_certs, parse_certs_with_stack, process_certs},
};
use crate::{Error, Result};

/// Builds the BoringSSL store and records its inputs for the OpenSSL backend.
pub(super) struct RootsBuilder {
    store: X509StoreBuilder,
    #[cfg(all(feature = "openssl", target_os = "linux"))]
    roots: super::openssl::Roots,
}

impl RootsBuilder {
    pub(super) fn new() -> std::result::Result<Self, ErrorStack> {
        Ok(RootsBuilder {
            store: X509StoreBuilder::new()?,
            #[cfg(all(feature = "openssl", target_os = "linux"))]
            roots: Default::default(),
        })
    }

    pub(super) fn add_cert(&mut self, cert: Certificate) -> std::result::Result<(), ErrorStack> {
        #[cfg(all(feature = "openssl", target_os = "linux"))]
        let der = cert.0.to_der()?;
        self.store.add_cert(cert.0)?;
        #[cfg(all(feature = "openssl", target_os = "linux"))]
        self.roots.der.push(der);
        Ok(())
    }

    fn set_default_paths(&mut self) -> std::result::Result<(), ErrorStack> {
        self.store.set_default_paths()?;
        #[cfg(all(feature = "openssl", target_os = "linux"))]
        {
            self.roots.default_paths = true;
        }
        Ok(())
    }

    fn verify_host(&mut self, host: &str) -> std::result::Result<(), ErrorStack> {
        let param = self.store.verify_param_mut();
        param.set_hostflags(X509CheckFlags::NEVER_CHECK_SUBJECT);
        match host.parse::<IpAddr>() {
            Ok(ip) => {
                param.set_ip(ip)?;
                #[cfg(all(feature = "openssl", target_os = "linux"))]
                {
                    self.roots.verify_ip = Some(ip);
                }
            }
            Err(_) => {
                param.set_host(host)?;
                #[cfg(all(feature = "openssl", target_os = "linux"))]
                {
                    self.roots.verify_host = Some(host.to_owned());
                }
            }
        }
        Ok(())
    }

    pub(super) fn build(self) -> CertStore {
        CertStore {
            store: Arc::new(self.store.build()),
            #[cfg(all(feature = "openssl", target_os = "linux"))]
            roots: Arc::new(self.roots),
        }
    }
}

/// A builder for constructing a [`CertStore`].
pub struct CertStoreBuilder {
    builder: Result<RootsBuilder>,
}

impl CertStoreBuilder {
    fn parse_cert<'c, C, P>(mut self, cert: C, parser: P) -> Self
    where
        C: Into<CertificateInput<'c>>,
        P: Fn(&'c [u8]) -> Result<Certificate>,
    {
        if let Ok(ref mut builder) = self.builder {
            let input = cert.into();
            let result = input
                .with_parser(parser)
                .and_then(|cert| builder.add_cert(cert).map_err(Error::tls));

            if let Err(err) = result {
                self.builder = Err(err);
            }
        }
        self
    }

    fn parse_certs<'c, I>(mut self, certs: I, parser: fn(&'c [u8]) -> Result<Certificate>) -> Self
    where
        I: IntoIterator,
        I::Item: Into<CertificateInput<'c>>,
    {
        if let Ok(ref mut builder) = self.builder {
            let certs = filter_map_certs(certs, parser);
            if let Err(err) = process_certs(certs, builder) {
                self.builder = Err(err);
            }
        }
        self
    }

    /// Adds a DER-encoded certificate to the certificate store.
    #[inline]
    pub fn add_der_cert<'c, C>(self, cert: C) -> Self
    where
        C: Into<CertificateInput<'c>>,
    {
        self.parse_cert(cert, Certificate::from_der)
    }

    /// Adds a PEM-encoded certificate to the certificate store.
    #[inline]
    pub fn add_pem_cert<'c, C>(self, cert: C) -> Self
    where
        C: Into<CertificateInput<'c>>,
    {
        self.parse_cert(cert, Certificate::from_pem)
    }

    /// Adds multiple DER-encoded certificates to the certificate store.
    #[inline]
    pub fn add_der_certs<'c, I>(self, certs: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<CertificateInput<'c>>,
    {
        self.parse_certs(certs, Certificate::from_der)
    }

    /// Adds multiple PEM-encoded certificates to the certificate store.
    #[inline]
    pub fn add_pem_certs<'c, I>(self, certs: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<CertificateInput<'c>>,
    {
        self.parse_certs(certs, Certificate::from_pem)
    }

    /// Adds a PEM-encoded certificate stack to the certificate store.
    pub fn add_stack_pem_certs<C>(mut self, certs: C) -> Self
    where
        C: AsRef<[u8]>,
    {
        if let Ok(ref mut builder) = self.builder {
            let result = Certificate::stack_from_pem(certs.as_ref())
                .and_then(|certs| process_certs(certs.into_iter(), builder));

            if let Err(err) = result {
                self.builder = Err(err);
            }
        }
        self
    }

    /// Load certificates from their default locations.
    ///
    /// These locations are read from the `SSL_CERT_FILE` and `SSL_CERT_DIR`
    /// environment variables if present, or defaults specified at OpenSSL
    /// build time otherwise.
    pub fn set_default_paths(mut self) -> Self {
        if let Ok(ref mut builder) = self.builder
            && let Err(err) = builder.set_default_paths()
        {
            self.builder = Err(Error::tls(err));
        }
        self
    }

    /// Requires peer certificates to be issued for `host`, a DNS name or IP address.
    ///
    /// The check runs during chain verification and does not depend on the request URI, so a
    /// server dialed by IP address can be verified against the DNS name in its certificate.
    /// The subject common name is never used as a fallback.
    ///
    /// Use it with [`ClientBuilder::tls_verify_hostname(false)`]. Otherwise the URI host is checked
    /// as well: a host of the same kind replaces this requirement, and one of the other kind must
    /// match too. The requirement applies to every client built with this store.
    ///
    /// [`ClientBuilder::tls_verify_hostname(false)`]: crate::ClientBuilder::tls_verify_hostname
    pub fn verify_host<H>(mut self, host: H) -> Self
    where
        H: AsRef<str>,
    {
        if let Ok(ref mut builder) = self.builder
            && let Err(err) = builder.verify_host(host.as_ref())
        {
            self.builder = Err(Error::tls(err));
        }
        self
    }

    /// Constructs the [`CertStore`].
    ///
    /// This method finalizes the builder and constructs the [`CertStore`]
    /// containing all the added certificates.
    #[inline]
    pub fn build(self) -> Result<CertStore> {
        self.builder.map(RootsBuilder::build)
    }
}

/// A thread-safe certificate store for TLS connections.
///
/// [`CertStore`] manages a collection of trusted certificates used for verifying peer identities.
/// It is designed to be shared and reused across requests and connections, similar to `Client`.
///
/// Internally, [`CertStore`] uses an [`Arc`] for reference counting, so you do **not** need to wrap
/// it in an additional [`Rc`] or [`Arc`] for sharing between threads or tasks.
///
/// To configure a [`CertStore`], use [`CertStore::builder()`]. You can also construct it from DER
/// or PEM certificates, or load system defaults.
///
/// [`Rc`]: std::rc::Rc
/// [`Arc`]: std::sync::Arc
#[derive(Clone)]
pub struct CertStore {
    pub(in crate::tls) store: Arc<X509Store>,
    #[cfg(all(feature = "openssl", target_os = "linux"))]
    pub(in crate::tls) roots: Arc<super::openssl::Roots>,
}

impl CertStore {
    /// Creates a new [`CertStoreBuilder`].
    #[inline]
    pub fn builder() -> CertStoreBuilder {
        CertStoreBuilder {
            builder: RootsBuilder::new().map_err(Error::builder),
        }
    }

    /// Creates a new [`CertStore`] from a collection of DER-encoded certificates.
    #[inline]
    pub fn from_der_certs<'c, C>(certs: C) -> Result<CertStore>
    where
        C: IntoIterator,
        C::Item: Into<CertificateInput<'c>>,
    {
        parse_certs(certs, Certificate::from_der)
    }

    /// Creates a new [`CertStore`] from a collection of PEM-encoded certificates.
    #[inline]
    pub fn from_pem_certs<'c, C>(certs: C) -> Result<CertStore>
    where
        C: IntoIterator,
        C::Item: Into<CertificateInput<'c>>,
    {
        parse_certs(certs, Certificate::from_pem)
    }

    /// Creates a new [`CertStore`] from a PEM-encoded certificate stack.
    #[inline]
    pub fn from_pem_stack<C>(certs: C) -> Result<CertStore>
    where
        C: AsRef<[u8]>,
    {
        parse_certs_with_stack(certs, Certificate::stack_from_pem)
    }
}
