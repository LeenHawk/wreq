use crate::tls::{
    TlsInfo,
    conn::{MaybeHttpsStream, TlsStream},
};

/// A trait for extracting TLS information from a connection.
pub trait TlsInfoFactory {
    #[inline]
    fn tls_info(&self) -> Option<TlsInfo> {
        None
    }
}

// Generic impl: any TlsStream can provide TLS info.
impl<T> TlsInfoFactory for TlsStream<T> {
    #[inline]
    fn tls_info(&self) -> Option<TlsInfo> {
        Some(self.peer_info())
    }
}

// Generic impl: MaybeHttpsStream delegates to the inner stream.
impl<T: TlsInfoFactory> TlsInfoFactory for MaybeHttpsStream<T> {
    fn tls_info(&self) -> Option<TlsInfo> {
        match self {
            MaybeHttpsStream::Https(tls) => tls.tls_info(),
            MaybeHttpsStream::Http(_) => None,
        }
    }
}
