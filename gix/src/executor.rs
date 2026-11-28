//! Runtime-agnostic blocking executor abstraction for offloading CPU- and disk-intensive work.
//!
//! Embedders can inject a [`BlockingExecutor`] via [`crate::open::Options::blocking_executor()`] (or
//! pass `None` to run work inline) so `gix`'s async APIs own when to run asynchronously on the
//! caller's executor versus offloading blocking work.
use std::{
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};

use gix_error::{ErrorExt, Result, message};

/// A heap-allocated `Send` future returned by [`BlockingExecutor::spawn_blocking()`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Error reported by a [`BlockingExecutor`] when the executor itself failed to run or complete a
/// blocking task (for example, worker panic, cancellation, or thread spawn failure).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockingExecutorError {
    message: String,
}

impl BlockingExecutorError {
    /// Construct a new executor error with a diagnostic message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Return the diagnostic message for this executor error.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for BlockingExecutorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BlockingExecutorError {}

/// An embedder-provided executor for running blocking CPU- or filesystem-intensive closures off an
/// async runtime's worker threads.
pub trait BlockingExecutor: Send + Sync + 'static {
    /// Schedule `work` onto a blocking worker thread and return a future that resolves once `work`
    /// has finished running.
    fn spawn_blocking(
        &self,
        work: Box<dyn FnOnce() + Send + 'static>,
    ) -> BoxFuture<'static, std::result::Result<(), BlockingExecutorError>>;
}

/// Optional [`BlockingExecutor`] carried by repository handles and options.
///
/// When `None`, blocking work executes inline on the caller's task.
#[derive(Clone, Default)]
pub struct BlockingPool {
    inner: Option<Arc<dyn BlockingExecutor>>,
}

impl fmt::Debug for BlockingPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockingPool")
            .field("configured", &self.inner.is_some())
            .finish()
    }
}

impl BlockingPool {
    /// Create a pool that runs work inline (no blocking thread offloading).
    pub fn inline() -> Self {
        Self { inner: None }
    }

    /// Create a pool backed by `executor`.
    pub fn new(executor: Arc<dyn BlockingExecutor>) -> Self {
        Self { inner: Some(executor) }
    }

    /// Create a pool from an optional executor (`None` runs inline).
    pub fn from_option(executor: Option<Arc<dyn BlockingExecutor>>) -> Self {
        Self { inner: executor }
    }

    /// Return the configured executor, if any.
    pub fn executor(&self) -> Option<&Arc<dyn BlockingExecutor>> {
        self.inner.as_ref()
    }

    /// Return `true` if no executor is configured and work executes inline.
    pub fn is_inline(&self) -> bool {
        self.inner.is_none()
    }

    /// Run `work` on the configured [`BlockingExecutor`], or inline if none is configured.
    pub async fn run<T, F>(&self, work: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let Some(executor) = &self.inner else {
            return Ok(work());
        };
        let slot: Arc<Mutex<Option<T>>> = Arc::new(Mutex::new(None));
        let slot_writer = Arc::clone(&slot);
        let fut = executor.spawn_blocking(Box::new(move || {
            let value = work();
            if let Ok(mut guard) = slot_writer.lock() {
                *guard = Some(value);
            }
        }));
        fut.await.map_err(|err| err.raise())?;
        let mut guard = slot
            .lock()
            .map_err(|_| BlockingExecutorError::new("blocking executor result lock poisoned").raise())?;
        guard
            .take()
            .ok_or_else(|| BlockingExecutorError::new("blocking executor completed without producing a result").raise())
    }

    /// Run a fallible closure `work` on the configured [`BlockingExecutor`], or inline if none is
    /// configured, flattening executor errors and operation errors into a single [`Result<T>`].
    pub async fn run_result<T, F>(&self, work: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        match self.run(work).await {
            Ok(inner) => inner,
            Err(err) => Err(err.and_raise(message("Blocking executor task failed"))),
        }
    }
}

/// Bounded async-to-sync byte pipe for streaming an async reader into a synchronous `BufRead`
/// consumer (such as `gix_pack::Bundle::write_to_directory`) running on a [`BlockingExecutor`].
#[cfg(all(feature = "async-network-client", not(feature = "blocking-network-client")))]
pub(crate) mod pipe {
    use std::{
        collections::VecDeque,
        io::{self, BufRead, Read},
        sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll, Waker},
        time::Duration,
    };

    /// Bounded in-memory pipe capacity providing backpressure between async network reads and
    /// blocking pack indexing.
    pub(crate) const DEFAULT_CAPACITY: usize = 256 * 1024;

    struct State {
        buf: VecDeque<u8>,
        capacity: usize,
        writer_closed: bool,
        reader_closed: bool,
        writer_error: Option<io::Error>,
        write_waker: Option<Waker>,
    }

    struct Shared {
        state: Mutex<State>,
        readable: Condvar,
    }

    pub(crate) struct AsyncPipeWriter {
        shared: Arc<Shared>,
    }

    pub(crate) struct SyncPipeReader {
        shared: Arc<Shared>,
        should_interrupt: Arc<AtomicBool>,
        chunk: Vec<u8>,
        pos: usize,
    }

    pub(crate) fn bounded(capacity: usize, should_interrupt: Arc<AtomicBool>) -> (AsyncPipeWriter, SyncPipeReader) {
        let capacity = capacity.max(4096);
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                buf: VecDeque::with_capacity(capacity.min(64 * 1024)),
                capacity,
                writer_closed: false,
                reader_closed: false,
                writer_error: None,
                write_waker: None,
            }),
            readable: Condvar::new(),
        });
        (
            AsyncPipeWriter {
                shared: Arc::clone(&shared),
            },
            SyncPipeReader {
                shared,
                should_interrupt,
                chunk: Vec::with_capacity(32 * 1024),
                pos: 0,
            },
        )
    }

    impl AsyncPipeWriter {
        pub(crate) async fn write_all(&mut self, mut data: &[u8]) -> io::Result<()> {
            while !data.is_empty() {
                let written = std::future::poll_fn(|cx| self.poll_write_chunk(cx, data)).await?;
                data = &data[written..];
            }
            Ok(())
        }

        fn poll_write_chunk(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
            let mut state = self
                .shared
                .state
                .lock()
                .map_err(|_| io::Error::other("pack pipe lock poisoned"))?;
            if state.reader_closed {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            }
            let available = state.capacity.saturating_sub(state.buf.len());
            if available == 0 {
                state.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let to_copy = data.len().min(available);
            state.buf.extend(&data[..to_copy]);
            self.shared.readable.notify_one();
            Poll::Ready(Ok(to_copy))
        }

        pub(crate) fn close_ok(self) {
            if let Ok(mut state) = self.shared.state.lock() {
                state.writer_closed = true;
            }
            self.shared.readable.notify_all();
        }

        pub(crate) fn close_err(self, err: io::Error) {
            if let Ok(mut state) = self.shared.state.lock() {
                if state.writer_error.is_none() {
                    state.writer_error = Some(err);
                }
                state.writer_closed = true;
            }
            self.shared.readable.notify_all();
        }
    }

    impl Drop for AsyncPipeWriter {
        fn drop(&mut self) {
            if let Ok(mut state) = self.shared.state.lock() {
                state.writer_closed = true;
            }
            self.shared.readable.notify_all();
        }
    }

    impl SyncPipeReader {
        fn refill(&mut self) -> io::Result<usize> {
            self.chunk.clear();
            self.pos = 0;
            let mut state = self
                .shared
                .state
                .lock()
                .map_err(|_| io::Error::other("pack pipe lock poisoned"))?;
            loop {
                if self.should_interrupt.load(Ordering::Relaxed) {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "pack stream interrupted"));
                }
                if !state.buf.is_empty() {
                    let take = state.buf.len().min(32 * 1024);
                    self.chunk.extend(state.buf.drain(..take));
                    if let Some(waker) = state.write_waker.take() {
                        waker.wake();
                    }
                    return Ok(self.chunk.len());
                }
                if let Some(err) = state.writer_error.take() {
                    return Err(err);
                }
                if state.writer_closed {
                    return Ok(0);
                }
                let (guard, _) = self
                    .shared
                    .readable
                    .wait_timeout(state, Duration::from_millis(25))
                    .map_err(|_| io::Error::other("pack pipe lock poisoned"))?;
                state = guard;
            }
        }
    }

    impl Read for SyncPipeReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let buf = self.fill_buf()?;
            let n = buf.len().min(out.len());
            out[..n].copy_from_slice(&buf[..n]);
            self.consume(n);
            Ok(n)
        }
    }

    impl BufRead for SyncPipeReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.pos >= self.chunk.len() {
                self.refill()?;
            }
            Ok(&self.chunk[self.pos..])
        }

        fn consume(&mut self, amt: usize) {
            self.pos = (self.pos + amt).min(self.chunk.len());
        }
    }

    impl Drop for SyncPipeReader {
        fn drop(&mut self) {
            if let Ok(mut state) = self.shared.state.lock() {
                state.reader_closed = true;
                if let Some(waker) = state.write_waker.take() {
                    waker.wake();
                }
            }
        }
    }
}
