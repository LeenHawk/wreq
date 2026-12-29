//! Drives a client through a [`TlsConnector`] implemented outside the crate.

#[allow(dead_code)]
#[path = "support/tls_cert.rs"]
mod tls_cert;

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use btls::{
    pkey::{PKey, Private},
    ssl::{AlpnError, Ssl, SslAcceptor, SslConnector, SslMethod},
    x509::X509,
};
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_btls::SslStream;
use wreq::{
    Client, Emulation, Proxy, Version,
    tls::{AlpnProtocol, TlsConnection, TlsConnector, TlsInfo, TlsOptions, TlsPeer},
};

/// The host and ALPN protocols of a [`TlsPeer`].
type Peer = (String, Vec<&'static [u8]>);

/// The ALPN protocol selected in each handshake a proxy accepted.
type Hops = Arc<Mutex<Vec<Option<Vec<u8>>>>>;

/// A connector that records each peer and offers the ALPN list it is given, or `offer`.
#[derive(Clone)]
struct TestConnector {
    ssl: SslConnector,
    offer: Option<&'static [u8]>,
    peers: Arc<Mutex<Vec<Peer>>>,
}

struct TestStream<Io>(SslStream<Io>);

impl TestConnector {
    fn new(root: &X509) -> TestConnector {
        let mut ssl = SslConnector::builder(SslMethod::tls()).unwrap();
        ssl.cert_store_mut().add_cert(root.clone()).unwrap();
        TestConnector {
            ssl: ssl.build(),
            offer: None,
            peers: Arc::default(),
        }
    }

    fn peers(&self) -> Vec<Peer> {
        std::mem::take(&mut self.peers.lock().unwrap())
    }
}

impl<Io> TlsConnector<Io> for TestConnector
where
    Io: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    type Connection = TestStream<Io>;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    async fn connect(&self, io: Io, peer: TlsPeer) -> Result<Self::Connection, Self::Error> {
        let alpn: Vec<_> = peer
            .alpn_protocols()
            .iter()
            .map(AlpnProtocol::as_bytes)
            .collect();
        let wire: Vec<u8> = match self.offer {
            Some(offer) => offer.to_vec(),
            None => alpn
                .iter()
                .flat_map(|name| [&[name.len() as u8], *name].concat())
                .collect(),
        };
        self.peers
            .lock()
            .unwrap()
            .push((peer.host().to_owned(), alpn));

        let mut ssl = self.ssl.configure()?;
        if !wire.is_empty() {
            ssl.set_alpn_protos(&wire)?;
        }
        let mut stream = SslStream::new(ssl.into_ssl(peer.host())?, io)?;
        Pin::new(&mut stream).connect().await?;
        Ok(TestStream(stream))
    }
}

impl<Io> TlsConnection for TestStream<Io>
where
    Io: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.0.ssl().selected_alpn_protocol()
    }

    fn peer_certificate_chain(&self) -> Option<Vec<Vec<u8>>> {
        let chain = self.0.ssl().peer_cert_chain()?;
        chain.iter().map(|cert| cert.to_der().ok()).collect()
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for TestStream<Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TestStream<Io> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn acceptor(cert: &X509, key: &PKey<Private>) -> SslAcceptor {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_certificate(cert).unwrap();
    acceptor.set_private_key(key).unwrap();
    acceptor.set_alpn_select_callback(|_, client| {
        btls::ssl::select_next_proto(b"\x02h2\x08http/1.1", client).ok_or(AlpnError::NOACK)
    });
    acceptor.build()
}

/// Serves HTTP/1 and HTTP/2 over TLS.
async fn serve(cert: &X509, key: &PKey<Private>) -> SocketAddr {
    let acceptor = acceptor(cert, key);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let ssl = Ssl::new(acceptor.context()).unwrap();
            tokio::spawn(async move {
                let mut stream = SslStream::new(ssl, tcp).unwrap();
                if Pin::new(&mut stream).accept().await.is_err() {
                    return;
                }
                let service = service_fn(|_: Request<Incoming>| async {
                    Ok::<_, hyper::Error>(Response::new(Full::<bytes::Bytes>::from("hello")))
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

/// Accepts CONNECT over TLS and returns the ALPN protocol of each accepted handshake.
async fn serve_https_proxy(cert: &X509, key: &PKey<Private>) -> (SocketAddr, Hops) {
    let acceptor = acceptor(cert, key);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hops: Hops = Arc::default();
    let seen = hops.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let ssl = Ssl::new(acceptor.context()).unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut stream = SslStream::new(ssl, tcp).unwrap();
                if Pin::new(&mut stream).accept().await.is_err() {
                    return;
                }
                let alpn = stream.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
                seen.lock().unwrap().push(alpn);

                let mut stream = BufReader::new(stream);
                let mut request = String::new();
                while !request.ends_with("\r\n\r\n") {
                    if stream.read_line(&mut request).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
                let target = request.strip_prefix("CONNECT ").expect("CONNECT request");
                let port = target
                    .split(' ')
                    .next()
                    .unwrap()
                    .rsplit(':')
                    .next()
                    .unwrap();
                let mut upstream = TcpStream::connect(format!("127.0.0.1:{port}"))
                    .await
                    .unwrap();
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                stream.flush().await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    (addr, hops)
}

fn test_cert() -> (X509, PKey<Private>) {
    tls_cert::self_signed("wreq.test", [127, 0, 0, 1].into())
}

const DEFAULT_ALPN: &[&[u8]] = if cfg!(feature = "http2") {
    &[b"h2", b"http/1.1"]
} else {
    &[b"http/1.1"]
};

const DEFAULT_VERSION: Version = if cfg!(feature = "http2") {
    Version::HTTP_2
} else {
    Version::HTTP_11
};

#[tokio::test]
async fn handshakes_go_through_the_connector() {
    let (cert, key) = test_cert();
    let addr = serve(&cert, &key).await;
    let url = format!("https://wreq.test:{}/", addr.port());
    let connector = TestConnector::new(&cert);
    let client = Client::builder()
        .no_proxy()
        .resolve("wreq.test", addr)
        .tls_connector(connector.clone())
        .tls_info(true)
        .build()
        .unwrap();

    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.version(), DEFAULT_VERSION);
    let info = response.extensions().get::<TlsInfo>().unwrap();
    assert_eq!(info.peer_certificate().unwrap(), cert.to_der().unwrap());
    assert_eq!(response.text().await.unwrap(), "hello");
    assert_eq!(
        connector.peers(),
        [("wreq.test".to_owned(), DEFAULT_ALPN.to_vec())]
    );

    // A pinned version narrows the list, and the pool keeps that connection apart.
    let response = client
        .get(&url)
        .version(Version::HTTP_11)
        .send()
        .await
        .unwrap();
    assert_eq!(response.version(), Version::HTTP_11);
    let http1: &[u8] = b"http/1.1";
    assert_eq!(connector.peers(), [("wreq.test".to_owned(), vec![http1])]);

    // The connector, not the client, decides whether the server certificate is trusted.
    let (other, _) = test_cert();
    let untrusting = Client::builder()
        .no_proxy()
        .resolve("wreq.test", addr)
        .tls_connector(TestConnector::new(&other))
        .build()
        .unwrap();
    let error = untrusting.get(&url).send().await.unwrap_err();
    assert!(error.is_connect(), "{error:?}");
}

#[tokio::test]
async fn https_proxy_hop_and_tunnel_use_the_connector() {
    let (cert, key) = test_cert();
    let addr = serve(&cert, &key).await;
    let (proxy, hops) = serve_https_proxy(&cert, &key).await;
    let connector = TestConnector::new(&cert);
    let client = Client::builder()
        .proxy(Proxy::all(format!("https://{proxy}")).unwrap())
        .tls_connector(connector.clone())
        .build()
        .unwrap();

    // The proxy server only checks the port, so `wreq.test` needs no resolution here.
    let url = format!("https://wreq.test:{}/", addr.port());
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.version(), DEFAULT_VERSION);
    assert_eq!(
        connector.peers(),
        [
            ("127.0.0.1".to_owned(), vec![]),
            ("wreq.test".to_owned(), DEFAULT_ALPN.to_vec()),
        ]
    );
    assert_eq!(*hops.lock().unwrap(), [None]);
}

#[tokio::test]
async fn negotiating_h2_where_it_is_not_allowed_fails() {
    let (cert, key) = test_cert();
    let addr = serve(&cert, &key).await;
    let mut connector = TestConnector::new(&cert);
    connector.offer = Some(b"\x02h2");
    let client = Client::builder()
        .no_proxy()
        .resolve("wreq.test", addr)
        .http1_only()
        .tls_connector(connector)
        .build()
        .unwrap();

    let url = format!("https://wreq.test:{}/", addr.port());
    let error = client.get(&url).send().await.unwrap_err();
    assert!(
        format!("{error:?}").contains("negotiated `h2`"),
        "{error:?}"
    );
}

#[tokio::test]
async fn built_in_tls_settings_conflict_with_the_connector() {
    let (cert, key) = test_cert();
    let addr = serve(&cert, &key).await;
    let builder = || Client::builder().tls_connector(TestConnector::new(&cert));

    let options = builder().tls_options(TlsOptions::default()).build();
    let error = options.err().unwrap();
    assert!(error.is_builder());
    assert!(format!("{error:?}").contains("tls_options"), "{error:?}");
    let error = builder().tls_verify(false).build().err().unwrap();
    assert!(format!("{error:?}").contains("tls_verify"), "{error:?}");

    // Request options are refused even when a pooled connection could serve the request.
    let client = builder()
        .no_proxy()
        .resolve("wreq.test", addr)
        .build()
        .unwrap();
    let url = format!("https://wreq.test:{}/", addr.port());
    client.get(&url).send().await.unwrap();
    let emulation = Emulation::builder()
        .tls_options(TlsOptions::default())
        .build(Default::default());
    let error = client
        .get(&url)
        .emulation(emulation)
        .send()
        .await
        .unwrap_err();
    assert!(format!("{error:?}").contains("TLS options"), "{error:?}");
}
