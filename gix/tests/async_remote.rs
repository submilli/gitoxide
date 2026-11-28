#![cfg(all(
    feature = "async-network-client",
    feature = "async-http-transport"
))]

use std::{
    any::Any,
    io::{self, Write},
    path::{Path, PathBuf},
    pin::Pin,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use gix::{
    BlockingExecutor, BlockingExecutorError, ThreadSafeRepository,
    executor::BoxFuture,
    protocol::{
        async_trait::async_trait,
        futures_io::{AsyncBufRead, AsyncRead, AsyncWrite},
        futures_lite::io::Cursor,
        transport::{
            Protocol,
            client::async_io::http::{self, GetResponse, Http, PostBodyDataKind, PostResponse},
        },
    },
};

struct ThreadPoolExecutor {
    offloaded: Arc<AtomicUsize>,
    fail_with: Option<String>,
}

impl ThreadPoolExecutor {
    fn new() -> (Arc<Self>, Arc<AtomicUsize>) {
        let offloaded = Arc::new(AtomicUsize::new(0));
        (
            Arc::new(Self {
                offloaded: Arc::clone(&offloaded),
                fail_with: None,
            }),
            offloaded,
        )
    }

    fn failing(msg: &str) -> Arc<Self> {
        Arc::new(Self {
            offloaded: Arc::new(AtomicUsize::new(0)),
            fail_with: Some(msg.to_owned()),
        })
    }
}

impl BlockingExecutor for ThreadPoolExecutor {
    fn spawn_blocking(
        &self,
        work: Box<dyn FnOnce() + Send + 'static>,
    ) -> BoxFuture<'static, Result<(), BlockingExecutorError>> {
        if let Some(msg) = &self.fail_with {
            let msg = msg.clone();
            return Box::pin(async move { Err(BlockingExecutorError::new(msg)) });
        }
        self.offloaded.fetch_add(1, Ordering::SeqCst);
        let done = Arc::new(Mutex::new((false, None::<std::task::Waker>)));
        let done_worker = Arc::clone(&done);
        std::thread::spawn(move || {
            work();
            if let Ok(mut guard) = done_worker.lock() {
                guard.0 = true;
                if let Some(waker) = guard.1.take() {
                    waker.wake();
                }
            }
        });
        Box::pin(async move {
            std::future::poll_fn(|cx| {
                let mut guard = done.lock().expect("executor completion lock");
                if guard.0 {
                    Poll::Ready(Ok(()))
                } else {
                    guard.1 = Some(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await
        })
    }
}

#[derive(Clone)]
struct SmartHttpBackend {
    bare_dir: PathBuf,
    get_count: Arc<AtomicUsize>,
    post_count: Arc<AtomicUsize>,
}

impl SmartHttpBackend {
    fn new(bare_dir: PathBuf) -> Self {
        Self {
            bare_dir,
            get_count: Arc::new(AtomicUsize::new(0)),
            post_count: Arc::new(AtomicUsize::new(0)),
        }
    }
}

struct PendingPost {
    bare_dir: PathBuf,
    service: String,
    body: Vec<u8>,
    closed: bool,
    response: Option<Vec<u8>>,
    post_count: Arc<AtomicUsize>,
}

struct AsyncPostBody(Arc<Mutex<PendingPost>>);

impl AsyncWrite for AsyncPostBody {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut pending = self.0.lock().expect("post lock");
        pending.body.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut pending = self.0.lock().expect("post lock");
        pending.closed = true;
        Poll::Ready(Ok(()))
    }
}

impl Drop for AsyncPostBody {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.0.lock() {
            pending.closed = true;
        }
    }
}

struct AsyncDeferredResponse {
    pending: Arc<Mutex<PendingPost>>,
    cursor: Option<Cursor<Vec<u8>>>,
}

impl AsyncDeferredResponse {
    fn ensure_response(&mut self) -> io::Result<&mut Cursor<Vec<u8>>> {
        if self.cursor.is_none() {
            let mut pending = self.pending.lock().expect("post lock");
            assert!(pending.closed, "POST body must be closed/dropped before reading response");
            let bytes = if let Some(existing) = pending.response.take() {
                existing
            } else {
                pending.post_count.fetch_add(1, Ordering::SeqCst);
                let subcmd = pending.service.strip_prefix("git-").unwrap_or(&pending.service);
                let mut child = Command::new("git")
                    .args([subcmd, "--stateless-rpc"])
                    .arg(&pending.bare_dir)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;
                child.stdin.take().expect("stdin").write_all(&pending.body)?;
                let output = child.wait_with_output()?;
                if !output.status.success() {
                    return Err(io::Error::other(format!(
                        "git {subcmd} failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    )));
                }
                output.stdout
            };
            self.cursor = Some(Cursor::new(bytes));
        }
        Ok(self.cursor.as_mut().expect("cursor initialized"))
    }
}

impl AsyncRead for AsyncDeferredResponse {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        match self.ensure_response() {
            Ok(cursor) => Pin::new(cursor).poll_read(cx, buf),
            Err(err) => Poll::Ready(Err(err)),
        }
    }
}

impl AsyncBufRead for AsyncDeferredResponse {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        match this.ensure_response() {
            Ok(cursor) => Pin::new(cursor).poll_fill_buf(cx),
            Err(err) => Poll::Ready(Err(err)),
        }
    }

    fn consume(mut self: Pin<&mut Self>, amt: usize) {
        if let Some(cursor) = self.cursor.as_mut() {
            Pin::new(cursor).consume(amt);
        }
    }
}

#[async_trait]
impl Http for SmartHttpBackend {
    type Headers = Cursor<Vec<u8>>;
    type ResponseBody = AsyncDeferredResponse;
    type PostBody = AsyncPostBody;

    async fn get(
        &mut self,
        url: &str,
        _base_url: &str,
        _headers: &[String],
    ) -> gix::Result<GetResponse<Self::Headers, Self::ResponseBody>> {
        self.get_count.fetch_add(1, Ordering::SeqCst);
        let service = if url.ends_with("service=git-upload-pack") {
            "git-upload-pack"
        } else if url.ends_with("service=git-receive-pack") {
            "git-receive-pack"
        } else {
            panic!("unexpected GET url: {url}");
        };
        let subcmd = service.strip_prefix("git-").expect("git- prefix");
        let output = Command::new("git")
            .args([subcmd, "--stateless-rpc", "--advertise-refs"])
            .arg(&self.bare_dir)
            .output()
            .expect("spawn git advertise-refs");
        assert!(
            output.status.success(),
            "advertise-refs failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let banner = format!("# service={service}\n");
        let pkt_len = format!("{:04x}", banner.len() + 4);
        let mut body = Vec::new();
        body.extend_from_slice(pkt_len.as_bytes());
        body.extend_from_slice(banner.as_bytes());
        body.extend_from_slice(b"0000");
        body.extend_from_slice(&output.stdout);
        let headers = format!("Content-Type: application/x-{service}-advertisement\r\n").into_bytes();
        let pending = Arc::new(Mutex::new(PendingPost {
            bare_dir: self.bare_dir.clone(),
            service: service.to_owned(),
            body: Vec::new(),
            closed: true,
            response: Some(body),
            post_count: Arc::clone(&self.post_count),
        }));
        Ok(GetResponse {
            headers: Cursor::new(headers),
            body: AsyncDeferredResponse { pending, cursor: None },
        })
    }

    fn post(
        &mut self,
        url: &str,
        _base_url: &str,
        _headers: &[String],
        _data_kind: PostBodyDataKind,
    ) -> gix::Result<PostResponse<Self::Headers, Self::ResponseBody, Self::PostBody>> {
        let service = if url.ends_with("/git-upload-pack") {
            "git-upload-pack"
        } else if url.ends_with("/git-receive-pack") {
            "git-receive-pack"
        } else {
            panic!("unexpected POST url: {url}");
        };
        let pending = Arc::new(Mutex::new(PendingPost {
            bare_dir: self.bare_dir.clone(),
            service: service.to_owned(),
            body: Vec::new(),
            closed: false,
            response: None,
            post_count: Arc::clone(&self.post_count),
        }));
        let headers = format!("Content-Type: application/x-{service}-result\r\n").into_bytes();
        Ok(PostResponse {
            post_body: AsyncPostBody(Arc::clone(&pending)),
            headers: Cursor::new(headers),
            body: AsyncDeferredResponse { pending, cursor: None },
        })
    }

    fn configure(&mut self, _config: &dyn Any) -> gix::Result {
        Ok(())
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn init_bare(dir: &Path) {
    run_git(dir, &["init", "--bare", "--initial-branch=main"]);
    run_git(dir, &["config", "http.receivepack", "true"]);
}

fn init_work(dir: &Path) {
    run_git(dir, &["init", "--initial-branch=main"]);
    run_git(dir, &["config", "user.name", "Tester"]);
    run_git(dir, &["config", "user.email", "tester@example.com"]);
    run_git(dir, &["remote", "add", "origin", "https://example.test/repo.git"]);
}

fn write_and_commit(dir: &Path, rel: &str, content: &str, msg: &str) -> String {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(&path, content).expect("write file");
    run_git(dir, &["add", rel]);
    run_git(dir, &["commit", "-m", msg]);
    run_git(dir, &["rev-parse", "HEAD"])
}

fn assert_send<T: Send>(_: &T) {}

#[async_std::test]
async fn async_local_operations_use_blocking_executor_or_inline() {
    let tmp = gix_testtools::tempfile::tempdir().expect("tempdir");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).expect("mkdir work");
    init_work(&work);
    let head = write_and_commit(&work, "hello.txt", "world\n", "initial");

    // 1. With an injected BlockingExecutor: work offloads onto it.
    let (exec, count) = ThreadPoolExecutor::new();
    let opts = gix::open::Options::isolated().blocking_executor(Some(exec as Arc<dyn BlockingExecutor>));
    let open_fut = ThreadSafeRepository::open_opts_async(&work, opts);
    assert_send(&open_fut);
    let repo = open_fut.await.expect("open async");
    assert!(count.load(Ordering::SeqCst) >= 1, "open should offload");

    let head_oid: gix::ObjectId = head.parse().expect("oid");
    assert!(repo.has_object_async(head_oid).await.expect("has object"));
    let header = repo.find_header_async(head_oid).await.expect("find header");
    assert_eq!(header.kind(), gix::objs::Kind::Commit);
    let obj = repo.find_object_async(head_oid).await.expect("find object");
    assert_eq!(obj.id, head_oid);
    let blob_id = repo.write_blob_async(b"async blob".to_vec()).await.expect("write blob");
    assert_eq!(
        repo.find_object_async(blob_id).await.expect("read back blob").data,
        b"async blob"
    );
    let head_ref = repo.find_reference_async("HEAD").await.expect("find HEAD");
    assert_eq!(head_ref.name.as_bstr(), "HEAD");
    assert!(count.load(Ordering::SeqCst) >= 7);

    // 2. With `None` (inline): still succeeds with zero offloads.
    let inline_repo = ThreadSafeRepository::open_opts_async(&work, gix::open::Options::isolated())
        .await
        .expect("open inline");
    assert!(inline_repo.blocking_executor().is_none());
    assert!(inline_repo.has_object_async(head_oid).await.expect("inline has_object"));

    // 3. Executor errors surface as downcastable `BlockingExecutorError`.
    let failing = ThreadPoolExecutor::failing("injected pool failure");
    let err = ThreadSafeRepository::open_opts_async(
        &work,
        gix::open::Options::isolated().blocking_executor(Some(failing as Arc<dyn BlockingExecutor>)),
    )
    .await
    .expect_err("failing executor must return error");
    assert!(
        err.downcast_any_ref::<BlockingExecutorError>().is_some(),
        "expected BlockingExecutorError in cause chain: {err:#}"
    );
}

#[async_std::test]
async fn async_http_fetch_and_push_roundtrip_with_executor_and_inline() {
    for (use_executor, algo) in [
        (true, "noop"),
        (true, "consecutive"),
        (false, "noop"),
    ] {
        let tmp = gix_testtools::tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("bare.git");
        let seed = tmp.path().join("seed");
        let client_dir = tmp.path().join("client");
        std::fs::create_dir_all(&bare).expect("mkdir bare");
        std::fs::create_dir_all(&seed).expect("mkdir seed");
        std::fs::create_dir_all(&client_dir).expect("mkdir client");
        init_bare(&bare);
        init_work(&seed);
        init_work(&client_dir);

        let c1 = write_and_commit(&seed, "README.md", "hello async\n", "c1");
        let c2 = write_and_commit(&seed, "dir/file.txt", "nested async\n", "c2");

        // Push c1+c2 from `seed` to `bare` via async HTTP push!
        let (exec, count) = ThreadPoolExecutor::new();
        let mut seed_opts = gix::open::Options::isolated()
            .config_overrides([format!("fetch.negotiationAlgorithm={algo}"), "pack.threads=1".into()]);
        if use_executor {
            seed_opts = seed_opts.blocking_executor(Some(exec.clone() as Arc<dyn BlockingExecutor>));
        }
        let seed_repo = ThreadSafeRepository::open_opts_async(&seed, seed_opts)
            .await
            .expect("open seed");

        let push_http = SmartHttpBackend::new(bare.clone());
        let url = gix::url::parse("https://example.test/repo.git").expect("url");
        let transport = http::Transport::new_http(push_http.clone(), url.clone(), Protocol::V1, false);
        let push_spec = gix::refspec::parse(
            "refs/heads/main:refs/heads/main".into(),
            gix::refspec::parse::Operation::Push,
        )
        .expect("spec")
        .to_owned();
        let interrupt = AtomicBool::new(false);
        let prep_push_fut = seed_repo
            .remote_at_without_url_rewrite("https://example.test/repo.git")
            .expect("remote")
            .to_connection_with_transport(transport)
            .with_credentials(|_| Ok(None))
            .prepare_push(
                gix::progress::Discard,
                gix::remote::push::Options {
                    extra_refspecs: vec![push_spec.clone()],
                    ..Default::default()
                },
                &interrupt,
            );
        assert_send(&prep_push_fut);
        let prepared_push = prep_push_fut.await.expect("prepare async push");
        assert_eq!(prepared_push.updates()[0].plan, gix::remote::push::UpdatePlan::Create);
        let send_fut = prepared_push.send(gix::progress::Discard, &interrupt);
        assert_send(&send_fut);
        let push_outcome = send_fut.await.expect("send async push");
        match &push_outcome.status {
            gix::remote::push::Status::Sent { response, pack } => {
                assert!(response.is_ok(), "push response not ok: {response:?}");
                assert!(pack.num_objects >= 5);
            }
            other => panic!("expected Sent, got {other:?}"),
        }
        assert_eq!(run_git(&bare, &["rev-parse", "refs/heads/main"]), c2);
        run_git(&bare, &["fsck", "--full", "--strict"]);
        if use_executor {
            assert!(count.load(Ordering::SeqCst) >= 3, "expected offloaded push work");
        } else {
            assert_eq!(count.load(Ordering::SeqCst), 0);
        }

        // Now fetch from `bare` into empty `client_dir` via async HTTP fetch!
        let (fetch_exec, fetch_count) = ThreadPoolExecutor::new();
        let mut client_opts = gix::open::Options::isolated()
            .config_overrides([format!("fetch.negotiationAlgorithm={algo}"), "pack.threads=1".into()]);
        if use_executor {
            client_opts = client_opts.blocking_executor(Some(fetch_exec as Arc<dyn BlockingExecutor>));
        }
        let client_repo = ThreadSafeRepository::open_opts_async(&client_dir, client_opts)
            .await
            .expect("open client");

        let fetch_http = SmartHttpBackend::new(bare.clone());
        let fetch_transport = http::Transport::new_http(fetch_http.clone(), url, Protocol::V1, false);
        let fetch_spec = gix::refspec::parse(
            "+refs/heads/*:refs/remotes/origin/*".into(),
            gix::refspec::parse::Operation::Fetch,
        )
        .expect("fetch spec")
        .to_owned();
        let prep_fetch_fut = client_repo
            .remote_at_without_url_rewrite("https://example.test/repo.git")
            .expect("remote")
            .with_fetch_tags(gix::remote::fetch::Tags::None)
            .to_connection_with_transport(fetch_transport)
            .with_credentials(|_| Ok(None))
            .prepare_fetch(
                gix::progress::Discard,
                gix::remote::ref_map::Options {
                    extra_refspecs: vec![fetch_spec],
                    ..Default::default()
                },
            );
        assert_send(&prep_fetch_fut);
        let prepared_fetch = prep_fetch_fut.await.expect("prepare async fetch");
        let recv_fut = prepared_fetch.receive(gix::progress::Discard, &interrupt);
        assert_send(&recv_fut);
        let fetch_outcome = recv_fut.await.expect("receive async fetch");
        assert!(
            matches!(fetch_outcome.status, gix::remote::fetch::Status::Change { .. }),
            "expected pack received, got {:?}",
            fetch_outcome.status
        );
        assert_eq!(run_git(&client_dir, &["rev-parse", "refs/remotes/origin/main"]), c2);
        assert_ne!(c1, c2);
        run_git(&client_dir, &["fsck", "--full", "--strict"]);
        if use_executor {
            assert!(
                fetch_count.load(Ordering::SeqCst) >= 4,
                "expected offloaded open + init + negotiate + pack indexing + ref updates"
            );
        } else {
            assert_eq!(fetch_count.load(Ordering::SeqCst), 0);
        }
    }
}

#[async_std::test]
async fn async_push_up_to_date_non_ff_and_before_send_abort() {
    let tmp = gix_testtools::tempfile::tempdir().expect("tempdir");
    let bare = tmp.path().join("bare.git");
    let work1 = tmp.path().join("work1");
    let work2 = tmp.path().join("work2");
    std::fs::create_dir_all(&bare).expect("mkdir bare");
    std::fs::create_dir_all(&work1).expect("mkdir work1");
    init_bare(&bare);
    init_work(&work1);

    write_and_commit(&work1, "f.txt", "v1\n", "v1");
    let (exec, _) = ThreadPoolExecutor::new();
    let repo1 = ThreadSafeRepository::open_opts_async(
        &work1,
        gix::open::Options::isolated().blocking_executor(Some(exec.clone() as Arc<dyn BlockingExecutor>)),
    )
    .await
    .expect("open work1");
    let url = gix::url::parse("https://example.test/repo.git").expect("url");
    let spec = gix::refspec::parse(
        "refs/heads/main:refs/heads/main".into(),
        gix::refspec::parse::Operation::Push,
    )
    .expect("spec")
    .to_owned();
    let interrupt = AtomicBool::new(false);

    // 1. Initial create push.
    let http1 = SmartHttpBackend::new(bare.clone());
    let prepared = repo1
        .remote_at_without_url_rewrite("https://example.test/repo.git")
        .expect("remote")
        .to_connection_with_transport(http::Transport::new_http(http1.clone(), url.clone(), Protocol::V1, false))
        .with_credentials(|_| Ok(None))
        .prepare_push(
            gix::progress::Discard,
            gix::remote::push::Options {
                extra_refspecs: vec![spec.clone()],
                ..Default::default()
            },
            &interrupt,
        )
        .await
        .expect("prepare create");
    prepared.send(gix::progress::Discard, &interrupt).await.expect("send create");
    assert_eq!(http1.post_count.load(Ordering::SeqCst), 1);

    // 2. Up-to-date push sends zero POSTs.
    let http2 = SmartHttpBackend::new(bare.clone());
    let prepared = repo1
        .remote_at_without_url_rewrite("https://example.test/repo.git")
        .expect("remote")
        .to_connection_with_transport(http::Transport::new_http(http2.clone(), url.clone(), Protocol::V1, false))
        .with_credentials(|_| Ok(None))
        .prepare_push(
            gix::progress::Discard,
            gix::remote::push::Options {
                extra_refspecs: vec![spec.clone()],
                ..Default::default()
            },
            &interrupt,
        )
        .await
        .expect("prepare up-to-date");
    let outcome = prepared.send(gix::progress::Discard, &interrupt).await.expect("send up-to-date");
    assert!(matches!(outcome.status, gix::remote::push::Status::UpToDate));
    assert_eq!(http2.post_count.load(Ordering::SeqCst), 0);

    // 3. before_send hook aborts before POST.
    write_and_commit(&work1, "f2.txt", "v2\n", "v2");
    let http3 = SmartHttpBackend::new(bare.clone());
    let prepared = repo1
        .remote_at_without_url_rewrite("https://example.test/repo.git")
        .expect("remote")
        .to_connection_with_transport(http::Transport::new_http(http3.clone(), url.clone(), Protocol::V1, false))
        .with_credentials(|_| Ok(None))
        .prepare_push(
            gix::progress::Discard,
            gix::remote::push::Options {
                extra_refspecs: vec![spec.clone()],
                ..Default::default()
            },
            &interrupt,
        )
        .await
        .expect("prepare hook");
    let err = prepared
        .with_before_send(|summary| {
            assert!(summary.num_objects >= 3);
            Err(gix::Error::from(gix_error::cancelled("fuel exhausted")))
        })
        .send(gix::progress::Discard, &interrupt)
        .await
        .expect_err("before_send must abort");
    assert!(err.to_string().contains("fuel exhausted"), "err: {err}");
    assert_eq!(http3.post_count.load(Ordering::SeqCst), 0);

    // 4. Advance remote from work2 -> non-fast-forward push from work1 is rejected without POST.
    run_git(tmp.path(), &["clone", bare.to_str().unwrap(), work2.to_str().unwrap()]);
    run_git(&work2, &["config", "user.name", "Tester"]);
    run_git(&work2, &["config", "user.email", "tester@example.com"]);
    write_and_commit(&work2, "other.txt", "remote\n", "remote advance");
    run_git(&work2, &["push", "origin", "main"]);

    let http4 = SmartHttpBackend::new(bare.clone());
    let prepared = repo1
        .remote_at_without_url_rewrite("https://example.test/repo.git")
        .expect("remote")
        .to_connection_with_transport(http::Transport::new_http(http4.clone(), url, Protocol::V1, false))
        .with_credentials(|_| Ok(None))
        .prepare_push(
            gix::progress::Discard,
            gix::remote::push::Options {
                extra_refspecs: vec![spec],
                ..Default::default()
            },
            &interrupt,
        )
        .await
        .expect("prepare non-ff");
    assert_eq!(
        prepared.updates()[0].plan,
        gix::remote::push::UpdatePlan::RejectedNonFastForward
    );
    let err = prepared
        .send(gix::progress::Discard, &interrupt)
        .await
        .expect_err("non-ff rejected");
    assert!(err.to_string().contains("non-fast-forward"), "err: {err}");
    assert_eq!(http4.post_count.load(Ordering::SeqCst), 0);
}
