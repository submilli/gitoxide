//! Native asynchronous Git smart-HTTP transport built on [`Http`].
use std::{
    any::Any,
    borrow::Cow,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use async_trait::async_trait;
use base64::Engine;
use bstr::BStr;
use futures_io::{AsyncBufRead, AsyncRead};
use futures_lite::io::AsyncReadExt;
use gix_error::{ErrorExt, Result, message};

pub use crate::client::http_redirect as redirect;
pub use traits::{GetResponse, Http, PostBodyDataKind, PostResponse};

use crate::{
    Protocol, Service,
    client::{
        self, MessageKind,
        async_io::{self, ExtendedBufRead, HandleProgress, ReadlineBufRead, RequestWriter, SetServiceResponse},
        capabilities::async_recv::Handshake,
    },
    packetline::{PacketLineRef, async_io::StreamingPeekableIter},
};

mod traits;

/// Maximum bytes of response header lines buffered while checking `Content-Type`.
const MAX_HEADER_BYTES: usize = 256 * 1024;

/// Maximum bytes drained from an unexpected error response body during handshake.
const MAX_ERROR_BODY_DRAIN_BYTES: u64 = 1024 * 1024;

/// An asynchronous smart-HTTP Git transport powered by any [`Http`] backend.
pub struct Transport<H: Http> {
    url: String,
    user_agent_header: &'static str,
    desired_version: Protocol,
    actual_version: Protocol,
    http: H,
    service: Option<Service>,
    line_provider: Option<Box<StreamingPeekableIter<H::ResponseBody>>>,
    credentials: Option<gix_sec::identity::Credentials>,
    trace: bool,
}

impl<H: Http> Transport<H> {
    /// Create a new instance with `http` as implementation to communicate to `url` using the given `desired_version`.
    /// Note that we will always fall back to other versions as supported by the server.
    /// If `trace` is `true`, all packetlines received or sent will be passed to the facilities of the `gix-trace` crate.
    pub fn new_http(http: H, url: gix_url::Url, desired_version: Protocol, trace: bool) -> Self {
        let credentials =
            url.user()
                .zip(url.password())
                .map(|(user, pass)| gix_sec::identity::Credentials::UsernamePassword {
                    username: user.to_string(),
                    password: pass.to_string(),
                    oauth_refresh_token: None,
                });
        Transport {
            url: url.to_bstring().to_string(),
            user_agent_header: concat!("User-Agent: git/oxide-", env!("CARGO_PKG_VERSION")),
            desired_version,
            actual_version: Default::default(),
            service: None,
            http,
            line_provider: None,
            credentials,
            trace,
        }
    }

    /// Returns the credentials that the transport uses when connecting to the remote.
    pub fn credentials(&self) -> Option<&gix_sec::identity::Credentials> {
        self.credentials.as_ref()
    }

    fn sync_redirected_base_url(&mut self) {
        Self::sync_redirected_base_url_from(&self.http, &mut self.url, &mut self.credentials);
    }

    fn sync_redirected_base_url_from(
        http: &H,
        url: &mut String,
        credentials: &mut Option<gix_sec::identity::Credentials>,
    ) {
        let Some(redirected_url) = http.redirected_base_url() else {
            return;
        };
        if redirected_url == *url {
            return;
        }
        if !redirect::can_reuse_credentials(&redirected_url, url) {
            *credentials = None;
        }
        *url = redirected_url;
    }

    fn validate_content_type_bytes(service: Service, kind: &str, raw_headers: &[u8]) -> std::result::Result<(), client::Error> {
        let wanted_content_type = format!("application/x-{}-{}", service.as_str(), kind);
        let text = std::str::from_utf8(raw_headers)
            .map_err(|err| client::Error::Io(io::Error::new(io::ErrorKind::InvalidData, err)))?;
        if !text.lines().any(|line| {
            let mut tokens = line.splitn(2, ':');
            tokens.next().zip(tokens.next()).is_some_and(|(name, value)| {
                name.eq_ignore_ascii_case("content-type") && value.trim() == wanted_content_type
            })
        }) {
            return Err(client::Error::Http(
                message!(
                    "Didn't find '{wanted_content_type}' header to indicate 'smart' protocol, and 'dumb' protocol is not supported."
                )
                .unsupported_error(),
            ));
        }
        Ok(())
    }

    async fn check_content_type(
        service: Service,
        kind: &str,
        mut headers: H::Headers,
    ) -> std::result::Result<(), client::Error> {
        let mut raw = Vec::new();
        let mut limited = (&mut headers).take((MAX_HEADER_BYTES + 1) as u64);
        limited.read_to_end(&mut raw).await?;
        if raw.len() > MAX_HEADER_BYTES {
            return Err(client::Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response headers exceeded size limit",
            )));
        }
        Self::validate_content_type_bytes(service, kind, &raw)
    }

    fn add_auth_if_present(&self, headers: &mut Vec<String>) -> std::result::Result<(), client::Error> {
        if let Some(credentials) = &self.credentials {
            #[cfg(not(feature = "http-client-insecure-credentials"))]
            if self.url.starts_with("http://") {
                return Err(client::Error::AuthenticationRefused(
                    "Will not send credentials in clear text over http",
                ));
            }
            let authorization = match credentials {
                gix_sec::identity::Credentials::UsernamePassword { username, password, .. } => format!(
                    "Authorization: Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
                ),
                gix_sec::identity::Credentials::Encoded {
                    authtype, credential, ..
                } => {
                    if authtype.is_empty()
                        || !authtype
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
                    {
                        return Err(client::Error::AuthenticationRefused(
                            "Invalid HTTP authentication scheme",
                        ));
                    }
                    if credential.is_empty() || credential.bytes().any(|byte| byte.is_ascii_control()) {
                        return Err(client::Error::AuthenticationRefused(
                            "Invalid HTTP authentication credential",
                        ));
                    }
                    format!("Authorization: {authtype} {credential}")
                }
            };
            headers.push(authorization);
        }
        Ok(())
    }
}

fn append_url(base: &str, suffix: &str) -> String {
    let mut buf = base.to_owned();
    if base.as_bytes().last() != Some(&b'/') {
        buf.push('/');
    }
    buf.push_str(suffix);
    buf
}

impl<H: Http> client::TransportWithoutIO for Transport<H> {
    fn set_credentials(
        &mut self,
        credentials: gix_sec::identity::Credentials,
    ) -> std::result::Result<(), client::Error> {
        self.credentials = Some(credentials);
        Ok(())
    }

    fn to_url(&self) -> Cow<'_, BStr> {
        Cow::Borrowed(self.url.as_str().into())
    }

    fn connection_persists_across_multiple_requests(&self) -> bool {
        false
    }

    fn configure(&mut self, config: &dyn Any) -> Result {
        self.http.configure(config)
    }
}

#[async_trait]
impl<H: Http> async_io::Transport for Transport<H> {
    async fn handshake<'a>(
        &mut self,
        service: Service,
        extra_parameters: &'a [(&'a str, Option<&'a str>)],
    ) -> std::result::Result<SetServiceResponse<'_>, client::Error> {
        let url = append_url(self.url.as_ref(), &format!("info/refs?service={}", service.as_str()));
        let mut headers = vec![self.user_agent_header.to_owned()];
        if self.desired_version != Protocol::V1 || !extra_parameters.is_empty() {
            let mut parameters = if self.desired_version != Protocol::V1 {
                let mut p = format!("version={}", self.desired_version as usize);
                if !extra_parameters.is_empty() {
                    p.push(':');
                }
                p
            } else {
                String::new()
            };
            parameters.push_str(
                &extra_parameters
                    .iter()
                    .map(|(key, value)| match value {
                        Some(value) => format!("{key}={value}"),
                        None => (*key).to_owned(),
                    })
                    .collect::<Vec<_>>()
                    .join(":"),
            );
            headers.push(format!("Git-Protocol: {parameters}"));
        }
        self.add_auth_if_present(&mut headers)?;
        let GetResponse { headers, mut body } = self
            .http
            .get(url.as_ref(), &self.url, &headers)
            .await
            .map_err(|err| {
                self.sync_redirected_base_url();
                client::Error::Http(err)
            })?;
        if let Err(err) = Self::check_content_type(service, "advertisement", headers).await {
            let _ = futures_lite::io::copy(
                (&mut body).take(MAX_ERROR_BODY_DRAIN_BYTES),
                &mut futures_lite::io::sink(),
            )
            .await;
            self.sync_redirected_base_url();
            return Err(err);
        }
        self.sync_redirected_base_url();

        let line_reader = self
            .line_provider
            .get_or_insert_with(|| Box::new(StreamingPeekableIter::new(body, &[PacketLineRef::Flush], self.trace)));

        let line_ = line_reader
            .peek_line()
            .await
            .ok_or(client::Error::ExpectedLine("capabilities, version or service"))???;
        let line = line_.as_text().ok_or(client::Error::ExpectedLine("text"))?;

        if let Some(announced_service) = line.as_bstr().strip_prefix(b"# service=") {
            if announced_service != service.as_str().as_bytes() {
                return Err(client::Error::Http(
                    message!(
                        "Expected to see service {:?}, but got {:?}",
                        service.as_str(),
                        announced_service
                    )
                    .raise(),
                ));
            }
            line_reader.as_read().read_to_end(&mut Vec::new()).await?;
        }

        let Handshake {
            capabilities,
            refs,
            protocol: actual_protocol,
        } = Handshake::from_lines_with_version_detection(line_reader).await?;
        self.actual_version = actual_protocol;
        self.service = Some(service);
        Ok(SetServiceResponse {
            actual_protocol,
            capabilities,
            refs,
        })
    }

    fn request(
        &mut self,
        write_mode: client::WriteMode,
        on_into_read: MessageKind,
        trace: bool,
    ) -> std::result::Result<RequestWriter<'_>, client::Error> {
        let service = self.service.ok_or(client::Error::MissingHandshake)?;
        let url = append_url(&self.url, service.as_str());
        let mut headers = vec![
            self.user_agent_header.to_owned(),
            format!("Content-Type: application/x-{}-request", service.as_str()),
            format!("Accept: application/x-{}-result", service.as_str()),
        ];
        self.add_auth_if_present(&mut headers)?;
        if self.actual_version != Protocol::V1 {
            headers.push(format!("Git-Protocol: version={}", self.actual_version as usize));
        }

        let PostResponse {
            headers,
            body,
            post_body,
        } = self
            .http
            .post(&url, &self.url, &headers, write_mode.into())
            .map_err(|err| {
                self.sync_redirected_base_url();
                client::Error::Http(err)
            })?;
        self.sync_redirected_base_url();
        let line_provider = self
            .line_provider
            .as_mut()
            .expect("handshake to have been called first");
        line_provider.replace(body);
        Ok(RequestWriter::new_from_bufread(
            post_body,
            Box::new(HeadersThenBody::<H, _> {
                headers: HeaderState::Reading {
                    headers,
                    buf: Vec::new(),
                    service,
                },
                body: line_provider.as_read_without_sidebands(),
            }),
            write_mode,
            on_into_read,
            trace,
        ))
    }
}

enum HeaderState<Hdr> {
    Reading {
        headers: Hdr,
        buf: Vec<u8>,
        service: Service,
    },
    Done,
}

struct HeadersThenBody<H: Http, B: Unpin> {
    headers: HeaderState<H::Headers>,
    body: B,
}

impl<H: Http, B: Unpin> HeadersThenBody<H, B> {
    fn poll_headers(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.headers {
                HeaderState::Done => return Poll::Ready(Ok(())),
                HeaderState::Reading { headers, buf, service } => {
                    let chunk = match Pin::new(&mut *headers).poll_fill_buf(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => {
                            self.headers = HeaderState::Done;
                            return Poll::Ready(Err(err));
                        }
                        Poll::Ready(Ok(chunk)) => chunk,
                    };
                    if chunk.is_empty() {
                        let service = *service;
                        let raw = std::mem::take(buf);
                        self.headers = HeaderState::Done;
                        return Poll::Ready(
                            Transport::<H>::validate_content_type_bytes(service, "result", &raw)
                                .map_err(io::Error::other),
                        );
                    }
                    let len = chunk.len();
                    if buf.len().saturating_add(len) > MAX_HEADER_BYTES {
                        self.headers = HeaderState::Done;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "HTTP response headers exceeded size limit",
                        )));
                    }
                    buf.extend_from_slice(chunk);
                    Pin::new(&mut *headers).consume(len);
                }
            }
        }
    }

    async fn ensure_headers(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_headers(cx)).await
    }
}

impl<H: Http, B: AsyncRead + Unpin> AsyncRead for HeadersThenBody<H, B> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_headers(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.body).poll_read(cx, buf)
    }
}

impl<H: Http, B: AsyncBufRead + Unpin> AsyncBufRead for HeadersThenBody<H, B> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        match this.poll_headers(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.body).poll_fill_buf(cx)
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        Pin::new(&mut self.get_mut().body).consume(amt);
    }
}

#[async_trait]
impl<H: Http, B: ReadlineBufRead + Unpin> ReadlineBufRead for HeadersThenBody<H, B> {
    async fn readline(&mut self) -> Option<io::Result<Result<PacketLineRef<'_>>>> {
        if let Err(err) = self.ensure_headers().await {
            return Some(Err(err));
        }
        self.body.readline().await
    }

    async fn readline_str(&mut self, line: &mut String) -> io::Result<usize> {
        self.ensure_headers().await?;
        self.body.readline_str(line).await
    }
}

#[async_trait]
impl<'a, H: Http, B: ExtendedBufRead<'a> + Unpin> ExtendedBufRead<'a> for HeadersThenBody<H, B> {
    fn set_progress_handler(&mut self, handle_progress: Option<HandleProgress<'a>>) {
        self.body.set_progress_handler(handle_progress);
    }

    async fn peek_data_line(&mut self) -> Option<io::Result<std::result::Result<&[u8], client::Error>>> {
        if let Err(err) = self.ensure_headers().await {
            return Some(Err(err));
        }
        self.body.peek_data_line().await
    }

    fn reset(&mut self, version: Protocol) {
        self.body.reset(version);
    }

    fn stopped_at(&self) -> Option<MessageKind> {
        self.body.stopped_at()
    }
}

/// Connect to the given `url` via async HTTP/S using `http` as implementation.
pub fn connect_http<H: Http>(http: H, url: gix_url::Url, desired_version: Protocol, trace: bool) -> Transport<H> {
    Transport::new_http(http, url, desired_version, trace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::async_io::Transport as _;
    use futures_lite::io::{AsyncWriteExt, Cursor};

    struct FailingHttp;

    #[async_trait]
    impl Http for FailingHttp {
        type Headers = Cursor<Vec<u8>>;
        type ResponseBody = Cursor<Vec<u8>>;
        type PostBody = futures_lite::io::Sink;

        async fn get(
            &mut self,
            _url: &str,
            _base_url: &str,
            _headers: &[String],
        ) -> Result<GetResponse<Self::Headers, Self::ResponseBody>> {
            Err(gix_error::ClassificationMarker::with_source(
                gix_error::Class::Retryable,
                message("temporary backend failure"),
            )
            .and_raise(message("GET failed")))
        }

        fn post(
            &mut self,
            _url: &str,
            _base_url: &str,
            _headers: &[String],
            _body: PostBodyDataKind,
        ) -> Result<PostResponse<Self::Headers, Self::ResponseBody, Self::PostBody>> {
            Err(io::Error::from(io::ErrorKind::ConnectionRefused).and_raise(message("POST failed")))
        }

        fn configure(&mut self, _config: &dyn Any) -> Result {
            Ok(())
        }
    }

    #[test]
    #[cfg(not(feature = "http-client-insecure-credentials"))]
    fn async_authentication_headers_refuse_cleartext() -> gix_error::TestResult {
        let mut transport = Transport::new_http(
            FailingHttp,
            "http://localhost/repo".try_into()?,
            Protocol::V2,
            false,
        );
        transport.credentials = Some(gix_sec::identity::Credentials::UsernamePassword {
            username: "user".into(),
            password: "secret".into(),
            oauth_refresh_token: None,
        });
        let mut headers = Vec::new();
        assert!(matches!(
            transport.add_auth_if_present(&mut headers),
            Err(client::Error::AuthenticationRefused(_))
        ));
        assert!(headers.is_empty());
        Ok(())
    }

    #[test]
    fn async_transport_futures_are_send() {
        fn assert_send<T: Send>(_: &T) {}
        let mut transport = Transport::new_http(
            FailingHttp,
            "https://localhost/repo".try_into().expect("valid URL"),
            Protocol::V1,
            false,
        );
        let fut = transport.handshake(Service::UploadPack, &[]);
        assert_send(&fut);
    }

    struct MockHttp {
        get_headers: Vec<u8>,
        get_body: Vec<u8>,
        post_headers: Vec<u8>,
        post_body: Vec<u8>,
    }

    #[async_trait]
    impl Http for MockHttp {
        type Headers = Cursor<Vec<u8>>;
        type ResponseBody = Cursor<Vec<u8>>;
        type PostBody = Cursor<Vec<u8>>;

        async fn get(
            &mut self,
            _url: &str,
            _base_url: &str,
            _headers: &[String],
        ) -> Result<GetResponse<Self::Headers, Self::ResponseBody>> {
            Ok(GetResponse {
                headers: Cursor::new(self.get_headers.clone()),
                body: Cursor::new(self.get_body.clone()),
            })
        }

        fn post(
            &mut self,
            _url: &str,
            _base_url: &str,
            _headers: &[String],
            _body: PostBodyDataKind,
        ) -> Result<PostResponse<Self::Headers, Self::ResponseBody, Self::PostBody>> {
            Ok(PostResponse {
                post_body: Cursor::new(Vec::new()),
                headers: Cursor::new(self.post_headers.clone()),
                body: Cursor::new(self.post_body.clone()),
            })
        }

        fn configure(&mut self, _config: &dyn Any) -> Result {
            Ok(())
        }
    }

    #[async_std::test]
    async fn async_http_v1_handshake_and_post_roundtrip() -> gix_error::TestResult {
        let mut adv = Vec::new();
        gix_packetline::async_io::encode::text_to_write(b"# service=git-upload-pack", &mut adv).await?;
        gix_packetline::async_io::encode::flush_to_write(&mut adv).await?;
        gix_packetline::async_io::encode::text_to_write(
            b"1111111111111111111111111111111111111111 refs/heads/main\0side-band-64k",
            &mut adv,
        )
        .await?;
        gix_packetline::async_io::encode::flush_to_write(&mut adv).await?;

        let mut post_resp = Vec::new();
        gix_packetline::async_io::encode::text_to_write(b"NAK", &mut post_resp).await?;

        let mock = MockHttp {
            get_headers: b"Content-Type: application/x-git-upload-pack-advertisement\r\n".to_vec(),
            get_body: adv,
            post_headers: b"Content-Type: application/x-git-upload-pack-result\r\n".to_vec(),
            post_body: post_resp,
        };
        let mut transport = Transport::new_http(mock, "https://example.com/repo".try_into()?, Protocol::V1, false);
        let mut resp = transport.handshake(Service::UploadPack, &[]).await?;
        assert_eq!(resp.actual_protocol, Protocol::V1);
        assert!(resp.capabilities.contains("side-band-64k"));
        let mut refs = resp.refs.take().expect("v1 refs");
        let mut line = String::new();
        let n = refs.readline_str(&mut line).await?;
        assert!(n > 0 && line.contains("refs/heads/main"), "got {line:?}");
        drop(refs);
        drop(resp);

        let mut writer = transport.request(
            client::WriteMode::OneLfTerminatedLinePerWriteCall,
            MessageKind::Flush,
            false,
        )?;
        writer.write_all(b"want 1111111111111111111111111111111111111111").await?;
        let mut reader = writer.into_read().await?;
        let mut reply = String::new();
        let n = reader.readline_str(&mut reply).await?;
        assert!(n > 0 && reply.trim() == "NAK", "got {reply:?}");
        Ok(())
    }
}
