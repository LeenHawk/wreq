//! OpenSSL 3 client sessions.

use std::{
    net::IpAddr,
    sync::{Arc, LazyLock},
};

use openssl::{
    ex_data::Index,
    pkey::PKey,
    ssl::{
        self, Ssl, SslContext, SslContextBuilder, SslMethod, SslMode, SslOptions,
        SslSessionCacheMode, SslVerifyMode, SslVersion, StatusType,
    },
    x509::{X509, verify::X509CheckFlags},
};
use tower::BoxError;

use super::{
    ConnectionDescriptor, Key, Scope, Session, TlsConnectorBuilder, TlsSession, TlsSessionCache,
};
use crate::{
    Error,
    tls::{TlsOptions, TlsVersion, trust::Identity},
};

/// The first OpenSSL 3 version number.
const OPENSSL_3: i64 = 0x3000_0000;

/// An OpenSSL client context and the per-session settings OpenSSL keeps outside it.
#[derive(Clone)]
pub struct OpenSslConnector {
    ctx: SslContext,
    resumption: Option<Resumption>,
    ocsp_stapling: bool,
    verify_host: Option<String>,
    verify_ip: Option<IpAddr>,
}

#[derive(Clone)]
pub(in crate::tls) struct ContextId(Arc<()>);

impl PartialEq for ContextId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for ContextId {}
impl std::hash::Hash for ContextId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::ptr::hash(Arc::as_ptr(&self.0), state);
    }
}

#[derive(Clone)]
struct Resumption {
    cache: Arc<dyn TlsSessionCache>,
    context: ContextId,
    index: Index<Ssl, Key>,
}

impl OpenSslConnector {
    /// Builds a context, failing on any setting OpenSSL cannot honor.
    pub fn new(
        builder: &TlsConnectorBuilder,
        opts: &TlsOptions,
        min_version: Option<TlsVersion>,
        max_version: Option<TlsVersion>,
    ) -> crate::Result<Self> {
        if openssl::version::number() < OPENSSL_3 {
            return Err(Error::builder(format!(
                "the OpenSSL backend requires OpenSSL 3 or later, found {}",
                openssl::version::version()
            )));
        }

        // Listing every field makes a new option fail to compile until it is handled here.
        let TlsOptions {
            alpn_protocols: _,
            alps_protocols,
            alps_use_new_codepoint,
            session_ticket,
            min_tls_version: _,
            max_tls_version: _,
            psk_dhe_ke,
            psk_skip_session_ticket,
            pre_shared_key,
            enable_ech_grease,
            permute_extensions,
            grease_enabled,
            aes_hw_override,
            random_aes_hw_override,
            enable_ocsp_stapling,
            enable_signed_cert_timestamps,
            record_size_limit,
            key_shares,
            renegotiation,
            renegotiation_scsv,
            delegated_credentials,
            curves_list,
            sigalgs_list,
            cipher_list,
            preserve_tls13_cipher_list,
            certificate_compressors,
            extension_permutation,
        } = opts;

        let unsupported = [
            ("alps_protocols", alps_protocols.is_some()),
            ("alps_use_new_codepoint", *alps_use_new_codepoint),
            ("psk_dhe_ke(false)", !psk_dhe_ke),
            ("psk_skip_session_ticket", *psk_skip_session_ticket),
            ("enable_ech_grease", *enable_ech_grease),
            ("permute_extensions", *permute_extensions == Some(true)),
            ("grease_enabled", *grease_enabled == Some(true)),
            ("aes_hw_override", aes_hw_override.is_some()),
            ("random_aes_hw_override", *random_aes_hw_override),
            (
                "enable_signed_cert_timestamps",
                *enable_signed_cert_timestamps,
            ),
            ("record_size_limit", record_size_limit.is_some()),
            ("key_shares", key_shares.is_some()),
            ("renegotiation(false)", !renegotiation),
            ("renegotiation_scsv", *renegotiation_scsv),
            ("delegated_credentials", delegated_credentials.is_some()),
            (
                "certificate_compressors",
                certificate_compressors
                    .as_deref()
                    .is_some_and(|list| !list.is_empty()),
            ),
            ("extension_permutation", extension_permutation.is_some()),
        ];
        if let Some((name, _)) = unsupported.iter().find(|(_, set)| *set) {
            return Err(Error::builder(format!(
                "TLS setting `{name}` is not supported by the OpenSSL backend"
            )));
        }

        let mut ctx = SslContextBuilder::new(SslMethod::tls_client()).map_err(Error::tls)?;

        // Async writes may be retried from another buffer. Client chains are sent as configured,
        // like BoringSSL, rather than completed from the trust store.
        ctx.set_mode(
            SslMode::AUTO_RETRY
                | SslMode::ENABLE_PARTIAL_WRITE
                | SslMode::ACCEPT_MOVING_WRITE_BUFFER
                | SslMode::RELEASE_BUFFERS
                | SslMode::NO_AUTO_CHAIN,
        );
        // Read all available ciphertext at once. Leaving a trailing close_notify in the socket
        // makes the kernel reset the connection when it is closed.
        ctx.set_read_ahead(true);
        // Match BoringSSL: never renegotiate, and read a missing close_notify as the end of data.
        ctx.set_options(SslOptions::NO_RENEGOTIATION | SslOptions::IGNORE_UNEXPECTED_EOF);
        let resumption = if *pre_shared_key {
            static INDEX: LazyLock<Result<Index<Ssl, Key>, openssl::error::ErrorStack>> =
                LazyLock::new(Ssl::new_ex_index);
            let index = INDEX.clone().map_err(Error::tls)?;
            let context = ContextId(Arc::new(()));
            let cache = builder.session_cache.clone();
            ctx.set_session_cache_mode(
                SslSessionCacheMode::CLIENT | SslSessionCacheMode::NO_INTERNAL,
            );
            ctx.set_new_session_callback({
                let cache = cache.clone();
                move |ssl, session| {
                    if let Some(key) = ssl.ex_data(index) {
                        cache.put(
                            key.clone(),
                            TlsSession(Session::OpenSsl {
                                session,
                                key: key.clone(),
                            }),
                        );
                    }
                }
            });
            Some(Resumption {
                cache,
                context,
                index,
            })
        } else {
            ctx.set_session_cache_mode(SslSessionCacheMode::OFF);
            None
        };
        if certificate_compressors.is_some() && openssl::version::number() >= 0x3020_0000 {
            // OpenSSL 3.2 added RFC 8879. rust-openssl does not expose these flags yet.
            const NO_TX_CERTIFICATE_COMPRESSION: u64 = 1 << 32;
            const NO_RX_CERTIFICATE_COMPRESSION: u64 = 1 << 33;
            ctx.set_options(SslOptions::from_bits_retain(
                NO_TX_CERTIFICATE_COMPRESSION | NO_RX_CERTIFICATE_COMPRESSION,
            ));
        }
        if !session_ticket {
            ctx.set_options(SslOptions::NO_TICKET);
        }

        // Unset bounds keep the defaults, including any set by the system `openssl.cnf`.
        if let Some(version) = min_version {
            ctx.set_min_proto_version(Some(ssl_version(version)?))
                .map_err(|err| rejected("min_tls_version", err))?;
        }
        if let Some(version) = max_version {
            ctx.set_max_proto_version(Some(ssl_version(version)?))
                .map_err(|err| rejected("max_tls_version", err))?;
        }

        if let Some(list) = cipher_list {
            let (modern, legacy): (Vec<_>, Vec<_>) = list.split(':').partition(|name| {
                matches!(
                    *name,
                    "TLS_AES_256_GCM_SHA384"
                        | "TLS_AES_128_GCM_SHA256"
                        | "TLS_CHACHA20_POLY1305_SHA256"
                )
            });
            if !modern.is_empty() && preserve_tls13_cipher_list.unwrap_or(true) {
                ctx.set_ciphersuites(&modern.join(":"))
                    .map_err(|err| rejected("cipher_list", err))?;
            }
            if !legacy.is_empty() || modern.is_empty() {
                set_cipher_list(&mut ctx, &legacy.join(":"))?;
            }
        }
        if let Some(list) = curves_list {
            ctx.set_groups_list(list)
                .map_err(|err| rejected("curves_list", err))?;
        }
        if let Some(list) = sigalgs_list {
            ctx.set_sigalgs_list(list)
                .map_err(|err| rejected("sigalgs_list", err))?;
        }

        if let Some(identity) = &builder.identity {
            set_identity(&mut ctx, identity)?;
        }
        if let Some(policy) = &builder.keylog {
            let handle = policy.clone().handle().map_err(Error::tls)?;
            ctx.set_keylog_callback(move |_, line| handle.write(line));
        }

        let (mut verify_host, mut verify_ip) = (None, None);
        if builder.cert_verification {
            #[cfg(feature = "webpki-roots")]
            let store = Some(
                builder
                    .cert_store
                    .as_ref()
                    .unwrap_or_else(|| super::ext::bundled_cert_store()),
            );
            #[cfg(not(feature = "webpki-roots"))]
            let store = builder.cert_store.as_ref();

            if let Some(store) = store {
                let roots = &store.roots;
                ctx.set_cert_store(roots.store()?);
                verify_host.clone_from(&roots.verify_host);
                verify_ip = roots.verify_ip;
            } else {
                ctx.set_default_verify_paths().map_err(Error::tls)?;
            }
            ctx.set_verify(SslVerifyMode::PEER);
        } else {
            ctx.set_verify(SslVerifyMode::NONE);
        }

        Ok(OpenSslConnector {
            ctx: ctx.build(),
            resumption,
            ocsp_stapling: *enable_ocsp_stapling,
            verify_host,
            verify_ip,
        })
    }

    pub fn resume(&self, ssl: &mut Ssl, descriptor: &ConnectionDescriptor) -> Result<(), BoxError> {
        let Some(state) = &self.resumption else {
            return Ok(());
        };
        let key = Key(descriptor.id(), Scope::OpenSsl(state.context.clone()));
        if let Some(TlsSession(Session::OpenSsl {
            session,
            key: origin,
        })) = state.cache.pop(&key)
            && origin == key
        {
            // SAFETY: the callback and connector share a token unique to this SSL_CTX.
            // Check the origin too, even when a caller supplies the session cache.
            #[allow(unsafe_code)]
            unsafe {
                ssl.set_session(&session)?;
            }
        }
        ssl.set_ex_data(state.index, key);
        Ok(())
    }

    /// Prepares a session for `host`, a DNS name or an IP address without brackets.
    pub fn session(
        &self,
        host: &str,
        sni: bool,
        verify_hostname: bool,
        alpn: Option<&[u8]>,
    ) -> Result<Ssl, BoxError> {
        let mut ssl = Ssl::new(&self.ctx)?;
        let ip = host.parse::<IpAddr>().ok();

        if sni && ip.is_none() {
            ssl.set_hostname(host)?;
        }
        if self.ocsp_stapling {
            ssl.set_status_type(StatusType::OCSP)?;
        }
        if let Some(protocols) = alpn.filter(|protocols| !protocols.is_empty()) {
            ssl.set_alpn_protos(protocols)?;
        }

        // The URI host replaces a `verify_host` of the same kind; the other kind must match too.
        let uri_name = (verify_hostname && ip.is_none()).then_some(host);
        let uri_ip = ip.filter(|_| verify_hostname);

        let param = ssl.param_mut();
        if let Some(name) = uri_name.or(self.verify_host.as_deref()) {
            // OpenSSL reads an empty name as "no check" and a leading dot as "any subdomain".
            if name.is_empty() || name.starts_with('.') {
                return Err(format!("invalid TLS host name `{name}`").into());
            }
            let mut flags = X509CheckFlags::NO_PARTIAL_WILDCARDS;
            if uri_name.is_none() {
                flags |= X509CheckFlags::NEVER_CHECK_SUBJECT;
            }
            param.set_hostflags(flags);
            param.set_host(name)?;
        }
        if let Some(ip) = uri_ip.or(self.verify_ip) {
            param.set_ip(ip)?;
        }

        Ok(ssl)
    }
}

/// Describes a failed handshake, adding the reason when the certificate was rejected.
pub fn handshake_error(ssl: &ssl::SslRef, err: ssl::Error) -> BoxError {
    let rejected = err.ssl_error().is_some_and(|stack| {
        stack
            .errors()
            .iter()
            .any(|err| err.reason() == Some("certificate verify failed"))
    });
    if rejected {
        format!("{err}: {}", ssl.verify_result().error_string()).into()
    } else {
        err.into()
    }
}

fn rejected(name: &str, err: openssl::error::ErrorStack) -> Error {
    Error::builder(format!("OpenSSL rejected TLS setting `{name}`: {err}"))
}

/// Sets the TLS 1.2 cipher list, failing on entries OpenSSL would silently skip.
fn set_cipher_list(ctx: &mut SslContextBuilder, list: &str) -> crate::Result<()> {
    let mut translated = Vec::new();
    for entry in list
        .split([':', ',', ' ', ';'])
        .filter(|entry| !entry.is_empty())
    {
        let name = entry.trim_start_matches(['!', '-', '+']);
        let operator = &entry[..entry.len() - name.len()];

        // OpenSSL validates commands such as `@SECLEVEL=1` itself.
        if name.starts_with('@') {
            translated.push(entry.to_owned());
            continue;
        }

        // Accept the IANA names BoringSSL also takes.
        let name = match name.starts_with("TLS_") && !name.contains('\0') {
            true => ssl::cipher_name(name),
            false => name,
        };

        // Removing or reordering an absent cipher does nothing, but adding one must work.
        if operator.is_empty() {
            let known = !name.starts_with("TLS_")
                && SslContextBuilder::new(SslMethod::tls_client())
                    .map_err(Error::tls)?
                    .set_cipher_list(name)
                    .is_ok();
            if !known {
                return Err(Error::builder(format!(
                    "`cipher_list` entry `{entry}` is not a TLS 1.2 cipher supported by OpenSSL"
                )));
            }
        }
        translated.push(format!("{operator}{name}"));
    }

    ctx.set_cipher_list(&translated.join(":"))
        .map_err(|err| rejected("cipher_list", err))
}

fn ssl_version(version: TlsVersion) -> crate::Result<SslVersion> {
    match version {
        TlsVersion::TLS_1_0 => Ok(SslVersion::TLS1),
        TlsVersion::TLS_1_1 => Ok(SslVersion::TLS1_1),
        TlsVersion::TLS_1_2 => Ok(SslVersion::TLS1_2),
        TlsVersion::TLS_1_3 => Ok(SslVersion::TLS1_3),
        _ => Err(Error::builder(format!(
            "{version:?} is not supported by the OpenSSL backend"
        ))),
    }
}

/// Copies the client certificate, chain and key into OpenSSL.
fn set_identity(ctx: &mut SslContextBuilder, identity: &Identity) -> crate::Result<()> {
    let convert = |cert: &btls::x509::X509| {
        let der = cert.to_der().map_err(Error::tls)?;
        X509::from_der(&der).map_err(Error::tls)
    };

    let key = identity
        .pkey
        .private_key_to_der_pkcs8()
        .map_err(Error::tls)?;
    let key = PKey::private_key_from_pkcs8(&key).map_err(Error::tls)?;

    ctx.set_certificate(&*convert(&identity.cert)?)
        .map_err(Error::tls)?;
    ctx.set_private_key(&key).map_err(Error::tls)?;
    for cert in &identity.chain {
        ctx.add_extra_chain_cert(convert(cert)?)
            .map_err(Error::tls)?;
    }
    Ok(())
}
