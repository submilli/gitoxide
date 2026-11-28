use async_trait::async_trait;
use futures_io::{AsyncBufRead, AsyncWrite};
use gix_error::Result;

use crate::client::WriteMode;

/// The return value of [`Http::get()`].
pub struct GetResponse<H, B> {
    /// The response headers.
    pub headers: H,
    /// The response body.
    pub body: B,
}

/// The return value of [`Http::post()`].
pub struct PostResponse<H, B, PB> {
    /// The body to post to the server as part of the request.
    ///
    /// **Note**: Implementations should close or drop the handle before reading the response to avoid deadlocks.
    pub post_body: PB,
    /// The headers of the post response.
    pub headers: H,
    /// The body of the post response.
    pub body: B,
}

/// Whether or not the post body is expected to fit into memory or not.
#[derive(PartialEq, Eq, Debug, Hash, Ord, PartialOrd, Clone, Copy)]
pub enum PostBodyDataKind {
    /// We know how much data we are sending and think it will fit into memory. This allows collecting it into a buffer
    /// and sending it with `Content-Length: <body-len>`.
    BoundedAndFitsIntoMemory,
    /// We don't know how much data we will send and assume it won't fit into memory. This enables streaming mode.
    Unbounded,
}

impl From<WriteMode> for PostBodyDataKind {
    fn from(m: WriteMode) -> Self {
        match m {
            WriteMode::Binary => PostBodyDataKind::Unbounded,
            WriteMode::OneLfTerminatedLinePerWriteCall => PostBodyDataKind::BoundedAndFitsIntoMemory,
        }
    }
}

impl<A, B, C> From<PostResponse<A, B, C>> for GetResponse<A, B> {
    fn from(v: PostResponse<A, B, C>) -> Self {
        GetResponse {
            headers: v.headers,
            body: v.body,
        }
    }
}

/// An asynchronous trait to abstract the HTTP operations needed to power all Git smart-HTTP interactions:
/// discovery via `GET` and protocol requests via `POST`.
///
/// Note that HTTP `401` responses must be turned into `std::io::Error` with `ErrorKind::PermissionDenied`
/// wrapping [`crate::client::AuthenticationRequired`] with the response's `WWW-Authenticate` values
/// when delegating authentication to `gix-protocol`, and other non-success HTTP statuses must be transformed
/// into `std::io::Error` with `ErrorKind::Other`.
#[async_trait]
pub trait Http: Send {
    /// A type providing response headers line by line (`Name: Value\r\n`).
    type Headers: AsyncBufRead + Unpin + Send;
    /// A type providing the response body asynchronously.
    type ResponseBody: AsyncBufRead + Unpin + Send;
    /// A type allowing the request body to be written asynchronously.
    type PostBody: AsyncWrite + Unpin + Send;

    /// Initiate an asynchronous `GET` request to `url` with `headers`, where `base_url + tail == url`.
    ///
    /// The `headers` are provided verbatim as `Name: Value` strings.
    async fn get(
        &mut self,
        url: &str,
        base_url: &str,
        headers: &[String],
    ) -> Result<GetResponse<Self::Headers, Self::ResponseBody>>;

    /// Initiate a `POST` request to `url` with `headers`, where `base_url + tail == url`.
    ///
    /// The returned [`PostResponse::post_body`] receives the request payload asynchronously.
    /// Callers flush and close/drop `post_body` before polling `headers` or `body`, allowing
    /// implementations to stream or lazily dispatch the HTTP request without blocking any thread.
    fn post(
        &mut self,
        url: &str,
        base_url: &str,
        headers: &[String],
        body: PostBodyDataKind,
    ) -> Result<PostResponse<Self::Headers, Self::ResponseBody, Self::PostBody>>;

    /// Pass implementation-specific configuration.
    fn configure(&mut self, config: &dyn std::any::Any) -> Result;

    /// Return the effective base URL after a backend accepted a redirect, if available.
    fn redirected_base_url(&self) -> Option<String> {
        None
    }
}
