//! TLS sessions and streams of either backend.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tower::BoxError;

use crate::tls::TlsInfo;

/// A configured session whose handshake has not started.
pub enum TlsHandshake {
    BoringSsl(btls::ssl::Ssl),
    #[cfg(all(feature = "openssl", target_os = "linux"))]
    OpenSsl(openssl::ssl::Ssl),
}

/// An established TLS stream.
pub enum TlsStream<T> {
    BoringSsl(tokio_btls::SslStream<T>),
    #[cfg(all(feature = "openssl", target_os = "linux"))]
    OpenSsl(tokio_openssl::SslStream<T>),
}

/// Runs `$body` with the stream of whichever backend is in use.
macro_rules! with_stream {
    ($value:expr, $stream:ident => $body:expr) => {
        match $value {
            TlsStream::BoringSsl($stream) => $body,
            #[cfg(all(feature = "openssl", target_os = "linux"))]
            TlsStream::OpenSsl($stream) => $body,
        }
    };
}

impl TlsHandshake {
    /// Performs the client handshake over `io`.
    pub async fn connect<T>(self, io: T) -> Result<TlsStream<T>, BoxError>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        match self {
            TlsHandshake::BoringSsl(ssl) => {
                let mut stream = tokio_btls::SslStream::new(ssl, io)?;
                Pin::new(&mut stream).connect().await?;
                Ok(TlsStream::BoringSsl(stream))
            }
            #[cfg(all(feature = "openssl", target_os = "linux"))]
            TlsHandshake::OpenSsl(ssl) => {
                let mut stream = tokio_openssl::SslStream::new(ssl, io)?;
                match Pin::new(&mut stream).connect().await {
                    Ok(()) => Ok(TlsStream::OpenSsl(stream)),
                    Err(err) => Err(super::openssl::handshake_error(stream.ssl(), err)),
                }
            }
        }
    }
}

impl<T> TlsStream<T> {
    /// Returns the transport under the TLS session.
    #[inline]
    pub fn get_ref(&self) -> &T {
        with_stream!(self, stream => stream.get_ref())
    }

    /// Returns the ALPN protocol the server selected.
    #[inline]
    pub fn selected_alpn_protocol(&self) -> Option<&[u8]> {
        with_stream!(self, stream => stream.ssl().selected_alpn_protocol())
    }

    /// Returns the peer's certificates.
    pub fn peer_info(&self) -> TlsInfo {
        with_stream!(self, stream => {
            let ssl = stream.ssl();
            TlsInfo {
                peer_certificate: ssl
                    .peer_certificate()
                    .and_then(|cert| cert.to_der().ok())
                    .map(Bytes::from),
                peer_certificate_chain: ssl.peer_cert_chain().map(|chain| {
                    chain
                        .iter()
                        .filter_map(|cert| cert.to_der().ok())
                        .map(Bytes::from)
                        .collect()
                }),
            }
        })
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<T> {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        with_stream!(self.get_mut(), stream => Pin::new(stream).poll_read(cx, buf))
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<T> {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        with_stream!(self.get_mut(), stream => Pin::new(stream).poll_write(cx, buf))
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        with_stream!(self.get_mut(), stream => Pin::new(stream).poll_write_vectored(cx, bufs))
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        with_stream!(self, stream => stream.is_write_vectored())
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        with_stream!(self.get_mut(), stream => Pin::new(stream).poll_flush(cx))
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        with_stream!(self.get_mut(), stream => Pin::new(stream).poll_shutdown(cx))
    }
}
