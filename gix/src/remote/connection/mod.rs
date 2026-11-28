#[cfg(feature = "async-network-client")]
use gix_transport::client::async_io::Transport;
#[cfg(feature = "blocking-network-client")]
use gix_transport::client::blocking_io::Transport;

use crate::{Remote, Result, types::RemoteDetached};

/// A function that performs a given credential action, trying to obtain credentials for an operation that needs it.
#[cfg(not(all(feature = "async-network-client", not(feature = "blocking-network-client"))))]
pub type AuthenticateFn<'a> =
    Box<dyn FnMut(gix_credentials::helper::Action) -> Result<Option<gix_credentials::protocol::Outcome>> + 'a>;

/// A function that performs a given credential action, trying to obtain credentials for an operation that needs it.
#[cfg(all(feature = "async-network-client", not(feature = "blocking-network-client")))]
pub type AuthenticateFn<'a> =
    Box<dyn FnMut(gix_credentials::helper::Action) -> Result<Option<gix_credentials::protocol::Outcome>> + Send + 'a>;

/// A type to represent an ongoing connection to a remote host, typically with the connection already established.
///
/// It can be used to perform a variety of operations with the remote without worrying about protocol details,
/// much like a remote procedure call.
pub struct Connection<'remote, 'auth, 'repo, T>
where
    T: Transport,
{
    pub(crate) remote: &'remote Remote<'repo>,
    pub(crate) authenticate: Option<AuthenticateFn<'auth>>,
    pub(crate) transport_options: Option<Box<dyn std::any::Any>>,
    pub(crate) transport: gix_protocol::SendFlushOnDrop<T>,
    pub(crate) handshake: Option<gix_protocol::Handshake>,
    pub(crate) trace: bool,
}

/// Like [`Connection`], but without borrowing its remote or repository.
pub(crate) struct ConnectionDetached<'a, T>
where
    T: Transport,
{
    pub(crate) remote: RemoteDetached,
    pub(crate) authenticate: Option<AuthenticateFn<'a>>,
    pub(crate) transport_options: Option<Box<dyn std::any::Any>>,
    pub(crate) transport: gix_protocol::SendFlushOnDrop<T>,
    pub(crate) handshake: Option<gix_protocol::Handshake>,
    pub(crate) trace: bool,
}

mod access;

///
pub mod ref_map;

///
pub mod fetch;

///
#[cfg(any(feature = "blocking-network-client", feature = "async-network-client"))]
pub mod push;

/// Native async remote operations backed by [`ThreadSafeRepository`](crate::ThreadSafeRepository)
/// and its injectable [`BlockingExecutor`](crate::BlockingExecutor).
#[cfg(all(feature = "async-network-client", not(feature = "blocking-network-client")))]
pub mod async_remote;
