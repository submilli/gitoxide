#![cfg(all(
    feature = "blocking-network-client",
    feature = "blocking-http-transport-reqwest-rust-tls"
))]

use std::{
    any::Any,
    io::{self, Cursor, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use gix::protocol::transport::{
    Protocol,
    client::blocking_io::http::{self, GetResponse, Http, PostBodyDataKind, PostResponse},
};

#[derive(Clone)]
struct ReceivePackHttp {
    bare_dir: PathBuf,
    get_count: Arc<AtomicUsize>,
    post_count: Arc<AtomicUsize>,
}

impl ReceivePackHttp {
    fn new(bare_dir: PathBuf) -> Self {
        Self {
            bare_dir,
            get_count: Arc::new(AtomicUsize::new(0)),
            post_count: Arc::new(AtomicUsize::new(0)),
        }
    }
}

struct PostBodyWriter {
    bare_dir: PathBuf,
    buf: Vec<u8>,
    response: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    post_count: Arc<AtomicUsize>,
}

impl Write for PostBodyWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for PostBodyWriter {
    fn drop(&mut self) {
        self.post_count.fetch_add(1, Ordering::SeqCst);
        let mut child = Command::new("git")
            .args(["receive-pack", "--stateless-rpc"])
            .arg(&self.bare_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn git receive-pack");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(&self.buf)
            .expect("write receive-pack stdin");
        let output = child.wait_with_output().expect("wait git receive-pack");
        assert!(
            output.status.success(),
            "git receive-pack failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        *self.response.lock().expect("lock response") = Some(output.stdout);
    }
}

struct DeferredResponseReader {
    response: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    cursor: Option<Cursor<Vec<u8>>>,
}

impl DeferredResponseReader {
    fn ensure_cursor(&mut self) -> &mut Cursor<Vec<u8>> {
        if self.cursor.is_none() {
            let bytes = self
                .response
                .lock()
                .expect("lock response")
                .take()
                .expect("POST body writer must be dropped before reading response");
            self.cursor = Some(Cursor::new(bytes));
        }
        self.cursor.as_mut().expect("cursor initialized")
    }
}

impl io::Read for DeferredResponseReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.ensure_cursor().read(buf)
    }
}

impl io::BufRead for DeferredResponseReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.ensure_cursor().fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.ensure_cursor().consume(amt);
    }
}

impl Http for ReceivePackHttp {
    type Headers = Cursor<Vec<u8>>;
    type ResponseBody = DeferredResponseReader;
    type PostBody = PostBodyWriter;

    fn get(
        &mut self,
        url: &str,
        _base_url: &str,
        _headers: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> gix::Result<GetResponse<Self::Headers, Self::ResponseBody>> {
        assert!(
            url.ends_with("/info/refs?service=git-receive-pack"),
            "unexpected GET url: {url}"
        );
        self.get_count.fetch_add(1, Ordering::SeqCst);
        let output = Command::new("git")
            .args(["receive-pack", "--stateless-rpc", "--advertise-refs"])
            .arg(&self.bare_dir)
            .output()
            .expect("spawn git receive-pack --advertise-refs");
        assert!(
            output.status.success(),
            "advertise-refs failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut body = b"001f# service=git-receive-pack\n0000".to_vec();
        body.extend_from_slice(&output.stdout);
        let headers = b"Content-Type: application/x-git-receive-pack-advertisement\r\n".to_vec();
        Ok(GetResponse {
            headers: Cursor::new(headers),
            body: DeferredResponseReader {
                response: Arc::new(std::sync::Mutex::new(Some(body))),
                cursor: None,
            },
        })
    }

    fn post(
        &mut self,
        url: &str,
        _base_url: &str,
        _headers: impl IntoIterator<Item = impl AsRef<str>>,
        _data_kind: PostBodyDataKind,
    ) -> gix::Result<PostResponse<Self::Headers, Self::ResponseBody, Self::PostBody>> {
        assert!(url.ends_with("/git-receive-pack"), "unexpected POST url: {url}");
        let response = Arc::new(std::sync::Mutex::new(None));
        let headers = b"Content-Type: application/x-git-receive-pack-result\r\n".to_vec();
        Ok(PostResponse {
            post_body: PostBodyWriter {
                bare_dir: self.bare_dir.clone(),
                buf: Vec::new(),
                response: Arc::clone(&response),
                post_count: Arc::clone(&self.post_count),
            },
            headers: Cursor::new(headers),
            body: DeferredResponseReader { response, cursor: None },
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
        "git {args:?} in {} failed:\nstdout: {}\nstderr: {}",
        dir.display(),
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

fn push_branch(
    work_dir: &Path,
    http: ReceivePackHttp,
    branch: &str,
    limits: gix::remote::push::Limits,
) -> gix::Result<gix::remote::push::Outcome> {
    let repo = gix::open(work_dir)?;
    let remote = repo.find_remote("origin")?;
    let url = gix::url::parse("https://example.test/repo.git")?;
    let transport = http::Transport::new_http(http, url, Protocol::V1, false);
    let spec = gix::refspec::parse(
        format!("refs/heads/{branch}:refs/heads/{branch}").as_str().into(),
        gix::refspec::parse::Operation::Push,
    )?
    .to_owned();
    let opts = gix::remote::push::Options {
        extra_refspecs: vec![spec],
        handshake_parameters: Vec::new(),
        limits,
    };
    let interrupt = AtomicBool::new(false);
    let prepared =
        remote
            .to_connection_with_transport(transport)
            .prepare_push(gix::progress::Discard, opts, &interrupt)?;
    prepared.send(gix::progress::Discard, &interrupt)
}

#[test]
fn push_create_fast_forward_and_up_to_date() {
    let tmp = gix_testtools::tempfile::tempdir().expect("tempdir");
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&bare).expect("mkdir bare");
    std::fs::create_dir_all(&work).expect("mkdir work");
    init_bare(&bare);
    init_work(&work);

    let c1 = write_and_commit(&work, "README.md", "hello\n", "initial");
    write_and_commit(&work, "dir/nested.txt", "nested payload\n", "add nested");
    let c2 = run_git(&work, &["rev-parse", "HEAD"]);

    // 1. Push brand-new branch to an empty bare repository.
    let http = ReceivePackHttp::new(bare.clone());
    let outcome = push_branch(&work, http.clone(), "main", Default::default()).expect("push create");
    assert_eq!(outcome.updates.len(), 1);
    assert_eq!(outcome.updates[0].plan, gix::remote::push::UpdatePlan::Create);
    assert!(outcome.updates[0].old.is_null());
    assert_eq!(outcome.updates[0].new.to_string(), c2);
    match &outcome.status {
        gix::remote::push::Status::Sent { response, pack } => {
            assert!(response.is_ok(), "response was not ok: {response:?}");
            assert!(
                pack.num_objects >= 5,
                "expected commits+trees+blobs, got {}",
                pack.num_objects
            );
        }
        other => panic!("expected Sent, got {other:?}"),
    }
    assert_eq!(http.get_count.load(Ordering::SeqCst), 1);
    assert_eq!(http.post_count.load(Ordering::SeqCst), 1);
    assert_eq!(run_git(&bare, &["rev-parse", "refs/heads/main"]), c2);
    run_git(&bare, &["fsck", "--full", "--strict"]);
    assert_ne!(c1, c2);

    // 2. Pushing again with no new commits is UpToDate and sends zero POSTs.
    let http_noop = ReceivePackHttp::new(bare.clone());
    let outcome = push_branch(&work, http_noop.clone(), "main", Default::default()).expect("push up-to-date");
    assert_eq!(outcome.updates[0].plan, gix::remote::push::UpdatePlan::UpToDate);
    assert!(matches!(outcome.status, gix::remote::push::Status::UpToDate));
    assert_eq!(http_noop.get_count.load(Ordering::SeqCst), 1);
    assert_eq!(http_noop.post_count.load(Ordering::SeqCst), 0);

    // 3. Fast-forward push sends only newly added objects (incremental pack).
    let c3 = write_and_commit(&work, "second.txt", "delta\n", "third commit");
    let http_ff = ReceivePackHttp::new(bare.clone());
    let outcome = push_branch(&work, http_ff.clone(), "main", Default::default()).expect("push ff");
    assert_eq!(outcome.updates[0].plan, gix::remote::push::UpdatePlan::FastForward);
    assert_eq!(outcome.updates[0].old.to_string(), c2);
    assert_eq!(outcome.updates[0].new.to_string(), c3);
    match &outcome.status {
        gix::remote::push::Status::Sent { response, pack } => {
            assert!(response.is_ok(), "response was not ok: {response:?}");
            // Only 1 commit + 1 root tree + 1 new blob = 3 objects (dir/ and README.md not re-packed).
            assert_eq!(
                pack.num_objects, 3,
                "expected incremental pack of 3 objects, got {pack:?}"
            );
        }
        other => panic!("expected Sent, got {other:?}"),
    }
    assert_eq!(run_git(&bare, &["rev-parse", "refs/heads/main"]), c3);
    run_git(&bare, &["fsck", "--full", "--strict"]);
}

#[test]
fn push_handles_revert_merge_empty_commit_and_delete() {
    let tmp = gix_testtools::tempfile::tempdir().expect("tempdir");
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&bare).expect("mkdir bare");
    std::fs::create_dir_all(&work).expect("mkdir work");
    init_bare(&bare);
    init_work(&work);

    // Base commit pushed to remote first.
    write_and_commit(&work, "base.txt", "base\n", "base");
    let http = ReceivePackHttp::new(bare.clone());
    push_branch(&work, http, "main", Default::default()).expect("initial push");

    // Create a branch with a revert-to-earlier-tree pattern (regression test for tree diff skipping).
    write_and_commit(&work, "a.txt", "alpha\n", "add a");
    write_and_commit(&work, "b.txt", "beta-1\n", "add b");
    write_and_commit(&work, "b.txt", "beta-2\n", "modify b");
    // Revert b.txt back to beta-1 so this commit's tree equals commit 2's tree!
    write_and_commit(&work, "b.txt", "beta-1\n", "revert b to beta-1");

    // Add an empty commit (same tree as parent).
    run_git(&work, &["commit", "--allow-empty", "-m", "empty commit"]);

    // Delete a file.
    run_git(&work, &["rm", "a.txt"]);
    run_git(&work, &["commit", "-m", "delete a"]);

    // Create a side branch and merge it.
    run_git(&work, &["checkout", "-b", "side", "HEAD~2"]);
    write_and_commit(&work, "side/file.txt", "from side\n", "side commit");
    run_git(&work, &["checkout", "main"]);
    run_git(&work, &["merge", "--no-ff", "side", "-m", "merge side"]);
    let tip = run_git(&work, &["rev-parse", "HEAD"]);

    let http = ReceivePackHttp::new(bare.clone());
    let outcome = push_branch(&work, http, "main", Default::default()).expect("push complex history");
    match &outcome.status {
        gix::remote::push::Status::Sent { response, .. } => {
            assert!(response.is_ok(), "response was not ok: {response:?}");
        }
        other => panic!("expected Sent, got {other:?}"),
    }
    assert_eq!(run_git(&bare, &["rev-parse", "refs/heads/main"]), tip);
    run_git(&bare, &["fsck", "--full", "--strict"]);
}

#[test]
fn push_refuses_non_fast_forward_without_sending_post() {
    let tmp = gix_testtools::tempfile::tempdir().expect("tempdir");
    let bare = tmp.path().join("bare.git");
    let work1 = tmp.path().join("work1");
    let work2 = tmp.path().join("work2");
    std::fs::create_dir_all(&bare).expect("mkdir bare");
    std::fs::create_dir_all(&work1).expect("mkdir work1");
    init_bare(&bare);
    init_work(&work1);

    write_and_commit(&work1, "f.txt", "v1\n", "v1");
    push_branch(&work1, ReceivePackHttp::new(bare.clone()), "main", Default::default()).expect("push v1");

    // Clone into work2 and advance remote.
    run_git(tmp.path(), &["clone", bare.to_str().unwrap(), work2.to_str().unwrap()]);
    run_git(&work2, &["config", "user.name", "Tester"]);
    run_git(&work2, &["config", "user.email", "tester@example.com"]);
    write_and_commit(&work2, "other.txt", "from work2\n", "v2 remote");
    run_git(&work2, &["push", "origin", "main"]);

    // Make a diverging commit in work1.
    write_and_commit(&work1, "local.txt", "diverged\n", "v2 local");

    let http = ReceivePackHttp::new(bare.clone());
    let err =
        push_branch(&work1, http.clone(), "main", Default::default()).expect_err("non-fast-forward must be refused");
    assert!(err.to_string().contains("non-fast-forward"), "unexpected error: {err}");
    assert_eq!(http.get_count.load(Ordering::SeqCst), 1);
    assert_eq!(http.post_count.load(Ordering::SeqCst), 0);
}

#[test]
fn push_surfaces_server_side_hook_rejection() {
    let tmp = gix_testtools::tempfile::tempdir().expect("tempdir");
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&bare).expect("mkdir bare");
    std::fs::create_dir_all(&work).expect("mkdir work");
    init_bare(&bare);
    init_work(&work);

    // Install a pre-receive hook that rejects every push.
    let hook = bare.join("hooks/pre-receive");
    std::fs::write(&hook, "#!/bin/sh\necho 'protected branch' >&2\nexit 1\n").expect("write hook");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).expect("chmod hook");
    }

    write_and_commit(&work, "f.txt", "hello\n", "initial");
    let outcome = push_branch(&work, ReceivePackHttp::new(bare.clone()), "main", Default::default())
        .expect("transport completes and parses report-status");
    match &outcome.status {
        gix::remote::push::Status::Sent { response, .. } => {
            assert!(response.unpack_ok);
            assert!(!response.is_ok());
            assert_eq!(response.ref_statuses.len(), 1);
            match &response.ref_statuses[0] {
                gix::protocol::push::RefStatus::Rejected { ref_name, reason } => {
                    assert_eq!(ref_name, "refs/heads/main");
                    assert!(!reason.is_empty(), "expected rejection reason");
                }
                other => panic!("expected Rejected, got {other:?}"),
            }
        }
        other => panic!("expected Sent, got {other:?}"),
    }
}

#[test]
fn push_before_send_hook_and_limits_prevent_post() {
    let tmp = gix_testtools::tempfile::tempdir().expect("tempdir");
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&bare).expect("mkdir bare");
    std::fs::create_dir_all(&work).expect("mkdir work");
    init_bare(&bare);
    init_work(&work);

    write_and_commit(&work, "big.txt", &"x".repeat(4096), "big");

    // 1. max_object_bytes rejects before POST.
    let http_obj = ReceivePackHttp::new(bare.clone());
    let err = push_branch(
        &work,
        http_obj.clone(),
        "main",
        gix::remote::push::Limits {
            max_object_bytes: Some(1024),
            ..Default::default()
        },
    )
    .expect_err("object limit exceeded");
    assert!(err.to_string().contains("object size limit"), "err: {err}");
    assert_eq!(http_obj.post_count.load(Ordering::SeqCst), 0);

    // 2. max_pack_bytes rejects before POST.
    let http_pack = ReceivePackHttp::new(bare.clone());
    let err = push_branch(
        &work,
        http_pack.clone(),
        "main",
        gix::remote::push::Limits {
            max_pack_bytes: Some(16),
            ..Default::default()
        },
    )
    .expect_err("pack limit exceeded");
    assert!(format!("{err:#}").contains("pack size limit"), "err: {err:#}");
    assert_eq!(http_pack.post_count.load(Ordering::SeqCst), 0);

    // 3. before_send hook aborts before POST.
    let http_hook = ReceivePackHttp::new(bare.clone());
    let repo = gix::open(&work).expect("open");
    let remote = repo.find_remote("origin").expect("remote");
    let url = gix::url::parse("https://example.test/repo.git").expect("url");
    let transport = http::Transport::new_http(http_hook.clone(), url, Protocol::V1, false);
    let spec = gix::refspec::parse(
        "refs/heads/main:refs/heads/main".into(),
        gix::refspec::parse::Operation::Push,
    )
    .expect("spec")
    .to_owned();
    let interrupt = AtomicBool::new(false);
    let prepared = remote
        .to_connection_with_transport(transport)
        .prepare_push(
            gix::progress::Discard,
            gix::remote::push::Options {
                extra_refspecs: vec![spec],
                ..Default::default()
            },
            &interrupt,
        )
        .expect("prepare");
    let err = prepared
        .with_before_send(|summary| {
            assert!(summary.num_objects >= 3);
            assert!(summary.pack_bytes > 0);
            Err(gix::Error::from(gix_error::cancelled("fuel exhausted")))
        })
        .send(gix::progress::Discard, &interrupt)
        .expect_err("before_send must abort");
    assert!(err.to_string().contains("fuel exhausted"), "err: {err}");
    assert_eq!(http_hook.post_count.load(Ordering::SeqCst), 0);

    // 4. should_interrupt aborts before handshake/POST.
    let http_cancel = ReceivePackHttp::new(bare.clone());
    let repo = gix::open(&work).expect("open");
    let remote = repo.find_remote("origin").expect("remote");
    let url = gix::url::parse("https://example.test/repo.git").expect("url");
    let transport = http::Transport::new_http(http_cancel.clone(), url, Protocol::V1, false);
    let spec = gix::refspec::parse(
        "refs/heads/main:refs/heads/main".into(),
        gix::refspec::parse::Operation::Push,
    )
    .expect("spec")
    .to_owned();
    let cancelled = AtomicBool::new(true);
    let err = remote
        .to_connection_with_transport(transport)
        .prepare_push(
            gix::progress::Discard,
            gix::remote::push::Options {
                extra_refspecs: vec![spec],
                ..Default::default()
            },
            &cancelled,
        )
        .err()
        .expect("cancelled push must error");
    assert!(err.to_string().contains("interrupted"), "err: {err}");
    assert_eq!(http_cancel.get_count.load(Ordering::SeqCst), 0);
    assert_eq!(http_cancel.post_count.load(Ordering::SeqCst), 0);
}

#[test]
fn push_skips_gitlink_submodule_entries_without_failing() {
    let tmp = gix_testtools::tempfile::tempdir().expect("tempdir");
    let bare = tmp.path().join("bare.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&bare).expect("mkdir bare");
    std::fs::create_dir_all(&work).expect("mkdir work");
    init_bare(&bare);
    init_work(&work);

    write_and_commit(&work, "README.md", "root\n", "initial");
    // Add a synthetic gitlink (mode 160000) referencing a commit not in this repo's ODB.
    run_git(
        &work,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,1111111111111111111111111111111111111111,submod",
        ],
    );
    run_git(&work, &["commit", "-m", "add gitlink"]);
    let tip = run_git(&work, &["rev-parse", "HEAD"]);

    let outcome =
        push_branch(&work, ReceivePackHttp::new(bare.clone()), "main", Default::default()).expect("push with gitlink");
    match &outcome.status {
        gix::remote::push::Status::Sent { response, .. } => {
            assert!(response.is_ok(), "response was not ok: {response:?}");
        }
        other => panic!("expected Sent, got {other:?}"),
    }
    assert_eq!(run_git(&bare, &["rev-parse", "refs/heads/main"]), tip);
    run_git(&bare, &["fsck", "--full", "--strict"]);
}
