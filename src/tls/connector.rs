//! Extension point for TLS implementations that live outside this crate.

use std::{
    borrow::Cow,
    fmt,
    future::Future,
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::Uri;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tower::BoxError;

use super::{AlpnProtocol, TlsInfo};
use crate::conn::{Connected, Connection};

/// Performs TLS handshakes for a [`Client`](crate::Client) in place of the built-in BoringSSL
/// backend.
///
/// Install an implementation with
/// [`ClientBuilder::tls_connector`](crate::ClientBuilder::tls_connector), which takes a
/// `TlsConnector<TlsIo>` whose connection implements [`TlsConnection`]. The connector owns the
/// whole TLS configuration: trust roots, verification, SNI, protocol versions and the ALPN list
/// it sends.
///
/// `connect` is called once for every TLS handshake of the client, including the handshake with
/// an HTTPS proxy and the handshake with the target inside a proxy tunnel. The client keeps one
/// connector for its lifetime and shares it between connection attempts.
///
/// Implementations are usually generic over `Io`, bounded by the I/O traits their TLS library
/// needs, so that they do not depend on [`TlsIo`].
pub trait TlsConnector<Io> {
    /// The established TLS stream.
    type Connection;

    /// The error returned when the handshake fails.
    type Error;

    /// Runs a client handshake with `peer` over `io`.
    fn connect(
        &self,
        io: Io,
        peer: TlsPeer,
    ) -> impl Future<Output = Result<Self::Connection, Self::Error>> + Send;
}

/// An established TLS stream returned by a [`TlsConnector`].
pub trait TlsConnection: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {
    /// Returns the ALPN protocol the server selected, if any.
    ///
    /// `h2` makes the client speak HTTP/2 on this connection; anything else means HTTP/1.
    fn negotiated_alpn(&self) -> Option<&[u8]>;

    /// Returns the DER encoded certificate chain of the peer, leaf first.
    ///
    /// Only read when [`ClientBuilder::tls_info`](crate::ClientBuilder::tls_info) is enabled.
    fn peer_certificate_chain(&self) -> Option<Vec<Vec<u8>>> {
        None
    }
}

/// The peer of one TLS handshake.
#[derive(Debug, Clone)]
pub struct TlsPeer {
    uri: Uri,
    alpn: Cow<'static, [AlpnProtocol]>,
}

/// The transport a TLS handshake runs over.
///
/// It is a TCP stream, a Unix socket, a proxy tunnel or another TLS stream, with the concrete
/// type erased. It implements tokio's [`AsyncRead`] and [`AsyncWrite`] under every runtime
/// feature; with `compio-rt` it must stay on the thread that created it.
pub struct TlsIo(Box<dyn Io>);

trait Io: AsyncRead + AsyncWrite + Send + Sync + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin> Io for T {}

/// A [`TlsConnector`] with its associated types erased.
pub(crate) trait DynTlsConnector: Send + Sync {
    fn connect(
        &self,
        io: TlsIo,
        peer: TlsPeer,
    ) -> BoxFuture<'_, Result<Box<dyn TlsConnection>, BoxError>>;
}

/// A TLS stream established by an external [`TlsConnector`].
pub(crate) struct ExternalStream {
    stream: Box<dyn TlsConnection>,
    connected: Connected,
}

// ===== impl TlsPeer =====

impl TlsPeer {
    pub(crate) fn new(uri: Uri, alpn: Option<Cow<'static, [AlpnProtocol]>>) -> TlsPeer {
        TlsPeer {
            uri,
            alpn: alpn.unwrap_or_default(),
        }
    }

    /// Returns the host to verify the certificate against, and to send as SNI when it is a DNS
    /// name. IPv6 addresses come without brackets.
    pub fn host(&self) -> &str {
        super::conn::TlsConnector::normalize_host(self.uri.host().unwrap_or_default())
    }

    /// Returns the ALPN protocols the built-in backend would offer in this handshake, in
    /// preference order.
    ///
    /// The list is empty for the handshake with an HTTPS proxy, holds one protocol when the
    /// client or the request is pinned to an HTTP version, and is `h2`, `http/1.1` otherwise.
    ///
    /// A connector may offer these in another order, offer fewer, or offer none. The handshake
    /// is rejected if the server selects `h2` when `h2` is not in this list.
    pub fn alpn_protocols(&self) -> &[AlpnProtocol] {
        &self.alpn
    }
}

// ===== impl TlsIo =====

impl fmt::Debug for TlsIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad("TlsIo")
    }
}

impl AsyncRead for TlsIo {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsIo {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

// ===== impl DynTlsConnector =====

impl<C> DynTlsConnector for C
where
    C: TlsConnector<TlsIo> + Send + Sync,
    C::Connection: TlsConnection,
    C::Error: Into<BoxError>,
{
    fn connect(
        &self,
        io: TlsIo,
        peer: TlsPeer,
    ) -> BoxFuture<'_, Result<Box<dyn TlsConnection>, BoxError>> {
        Box::pin(async move {
            match TlsConnector::connect(self, io, peer).await {
                Ok(stream) => Ok(Box::new(stream) as Box<dyn TlsConnection>),
                Err(err) => Err(err.into()),
            }
        })
    }
}

impl dyn DynTlsConnector {
    /// Runs the handshake over `io` and checks the negotiated protocol against `peer`.
    pub(crate) async fn handshake<T>(
        &self,
        io: T,
        peer: TlsPeer,
    ) -> Result<ExternalStream, BoxError>
    where
        T: AsyncRead + AsyncWrite + Connection + Send + Sync + Unpin + 'static,
    {
        let connected = io.connected();
        let h2_allowed = peer.alpn.contains(&AlpnProtocol::HTTP2);
        let stream = self.connect(TlsIo(Box::new(io)), peer).await?;

        let connected = match stream.negotiated_alpn() {
            Some(alpn) if AlpnProtocol::HTTP2.eq(alpn) => {
                if !h2_allowed {
                    return Err("TLS connector negotiated `h2` on a connection that cannot \
                                use HTTP/2"
                        .into());
                }
                connected.negotiated_h2()
            }
            _ => connected,
        };

        Ok(ExternalStream { stream, connected })
    }
}

// ===== impl ExternalStream =====

impl ExternalStream {
    pub(crate) fn info(&self) -> TlsInfo {
        let chain = self.stream.peer_certificate_chain();
        TlsInfo {
            peer_certificate: chain
                .as_ref()
                .and_then(|chain| chain.first().cloned().map(Bytes::from)),
            peer_certificate_chain: chain.map(|chain| chain.into_iter().map(Bytes::from).collect()),
        }
    }
}

impl Connection for ExternalStream {
    #[inline]
    fn connected(&self) -> Connected {
        self.connected.clone()
    }
}

impl AsyncRead for ExternalStream {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ExternalStream {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
