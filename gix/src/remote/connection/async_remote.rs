//! Fully asynchronous `Send`-safe remote operations (`fetch` and `push`) backed by
//! [`ThreadSafeRepository`] and its injectable [`BlockingExecutor`](crate::BlockingExecutor).
//!
//! Network I/O runs natively on the caller's async executor while CPU- and disk-intensive work
//! (ancestry checks, negotiation graph walks, pack generation/indexing, and reference updates)
//! offloads onto the repository's configured [`BlockingExecutor`](crate::BlockingExecutor) (or
//! runs inline when `None` is configured).
use std::{
    any::Any,
    io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::bstr::ByteSlice;
use gix_error::{ErrorExt, ResultExt, bail, cancelled, message, validation};
use gix_hash::ObjectId;
use gix_odb::store::RefreshMode;
use gix_protocol::{
    AsyncFetchOptions,
    fetch::{Arguments, AsyncNegotiate, negotiate},
    futures_io::AsyncBufRead,
    futures_lite::io::{AsyncReadExt, AsyncWriteExt},
};
use gix_transport::client::async_io::Transport;
use gix_utils::progress::{NestedProgress, Progress};

use crate::{
    BlockingPool, Result, ThreadSafeRepository,
    config::{
        cache::util::ApplyLeniency,
        tree::{Clone, Fetch},
    },
    executor::pipe,
    remote::{
        self,
        connection::{AuthenticateFn, access::configured_credentials_for_current_url, fetch::refs, push},
        fetch::{self, DryRun, RefLogMessage, RefMap, WritePackedRefs, negotiate::Algorithm, outcome},
        ref_map,
    },
    types::RemoteDetached,
};

/// An owned, `Send + Sync` remote handle bound to a [`ThreadSafeRepository`].
///
/// Use [`ThreadSafeRepository::remote_at()`], [`ThreadSafeRepository::remote_at_without_url_rewrite()`],
/// or [`ThreadSafeRepository::find_remote()`] to create one, then call
/// [`to_connection_with_transport()`](Self::to_connection_with_transport) to obtain a `Send`
/// [`AsyncConnection`].
#[derive(Clone)]
pub struct AsyncRemote {
    repo: ThreadSafeRepository,
    remote: RemoteDetached,
    push_specs: Vec<gix_refspec::RefSpec>,
}

impl ThreadSafeRepository {
    /// Create an owned async remote at `url`, applying configured URL rewrite rules.
    pub fn remote_at<Url, E>(&self, url: Url) -> Result<AsyncRemote>
    where
        Url: TryInto<gix_url::Url, Error = E>,
        E: std::error::Error + Send + Sync + 'static,
    {
        let local = self.to_thread_local();
        let remote = local.remote_at(url)?;
        let push_specs = remote.push_specs.clone();
        Ok(AsyncRemote {
            repo: self.clone(),
            remote: remote.detached(),
            push_specs,
        })
    }

    /// Create an owned async remote at `url` without applying URL rewrite rules.
    pub fn remote_at_without_url_rewrite<Url, E>(&self, url: Url) -> Result<AsyncRemote>
    where
        Url: TryInto<gix_url::Url, Error = E>,
        E: std::error::Error + Send + Sync + 'static,
    {
        let local = self.to_thread_local();
        let remote = local.remote_at_without_url_rewrite(url)?;
        let push_specs = remote.push_specs.clone();
        Ok(AsyncRemote {
            repo: self.clone(),
            remote: remote.detached(),
            push_specs,
        })
    }

    /// Find the configured remote named `name_or_url` as an owned [`AsyncRemote`].
    pub fn find_remote(&self, name_or_url: impl gix_utils::AsBStr) -> Result<AsyncRemote> {
        let local = self.to_thread_local();
        let remote = local.find_remote(name_or_url)?;
        let push_specs = remote.push_specs.clone();
        Ok(AsyncRemote {
            repo: self.clone(),
            remote: remote.detached(),
            push_specs,
        })
    }
}

impl AsyncRemote {
    /// Configure how tags are fetched by this remote.
    pub fn with_fetch_tags(mut self, tags: fetch::Tags) -> Self {
        self.remote.fetch_tags = tags;
        self
    }

    /// Create an [`AsyncConnection`] using the caller-provided async `transport`.
    pub fn to_connection_with_transport<T>(self, transport: T) -> AsyncConnection<'static, T>
    where
        T: Transport,
    {
        let trace = self.repo.config.trace_packet();
        AsyncConnection {
            repo: self.repo,
            remote: self.remote,
            push_specs: self.push_specs,
            authenticate: None,
            transport_options: None,
            transport: gix_protocol::SendFlushOnDrop::new(transport, trace),
            handshake: None,
            trace,
        }
    }
}

/// An owned, `Send`-safe async connection to a remote repository.
pub struct AsyncConnection<'auth, T>
where
    T: Transport,
{
    repo: ThreadSafeRepository,
    remote: RemoteDetached,
    push_specs: Vec<gix_refspec::RefSpec>,
    authenticate: Option<AuthenticateFn<'auth>>,
    transport_options: Option<Box<dyn Any + Send>>,
    transport: gix_protocol::SendFlushOnDrop<T>,
    handshake: Option<gix_protocol::Handshake>,
    trace: bool,
}

impl<'auth, T> AsyncConnection<'auth, T>
where
    T: Transport,
{
    /// Set a custom credentials callback invoked if the remote requests authentication.
    pub fn with_credentials<'b>(
        self,
        helper: impl FnMut(gix_credentials::helper::Action) -> Result<Option<gix_credentials::protocol::Outcome>>
        + Send
        + 'b,
    ) -> AsyncConnection<'b, T> {
        AsyncConnection {
            repo: self.repo,
            remote: self.remote,
            push_specs: self.push_specs,
            authenticate: Some(Box::new(helper)),
            transport_options: self.transport_options,
            transport: self.transport,
            handshake: self.handshake,
            trace: self.trace,
        }
    }

    /// Provide custom transport configuration before the first handshake is performed.
    pub fn with_transport_options(mut self, config: Box<dyn Any + Send>) -> Self {
        self.transport_options = Some(config);
        self
    }

    /// Mutable access to the underlying async transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport.inner
    }

    /// Perform an asynchronous `git-upload-pack` handshake and obtain the remote's ref-map.
    pub fn prepare_fetch<'a>(
        self,
        progress: impl Progress + 'a,
        options: ref_map::Options,
    ) -> crate::executor::BoxFuture<'a, Result<AsyncFetchPrepare<'auth, T>>>
    where
        'auth: 'a,
        T: 'a,
    {
        Box::pin(self.prepare_fetch_inner(progress, options))
    }

    async fn prepare_fetch_inner(
        mut self,
        mut progress: impl Progress,
        mut options: ref_map::Options,
    ) -> Result<AsyncFetchPrepare<'auth, T>> {
        if self.remote.fetch_specs.is_empty() && options.extra_refspecs.is_empty() {
            bail!(validation(
                "Cannot perform a meaningful fetch operation without any configured ref-specs"
            ));
        }
        if let Some(tag_spec) = self.remote.fetch_tags.to_refspec().map(|spec| spec.to_owned())
            && !options.extra_refspecs.contains(&tag_spec)
        {
            options.extra_refspecs.push(tag_spec);
        }

        let url = self.transport.inner.to_url().into_owned();
        if self.transport_options.is_none() {
            let local = self.repo.to_thread_local();
            if let Some(opts) = local
                .transport_options(url.as_bstr(), self.remote.name.as_ref().map(remote::Name::as_bstr))
                .or_raise(|| message!("Failed to configure the transport before connecting to {url:?}"))?
            {
                self.transport
                    .inner
                    .configure(&*opts)
                    .or_raise(|| message("Failed to configure the transport layer"))?;
            }
        } else if let Some(config) = self.transport_options.as_ref() {
            self.transport
                .inner
                .configure(&**config)
                .or_raise(|| message("Failed to configure the transport layer"))?;
        }

        let mut credentials_storage;
        let authenticate = match self.authenticate.as_mut() {
            Some(f) => f,
            None => {
                credentials_storage = configured_credentials_for_current_url(self.repo.to_thread_local());
                &mut credentials_storage
            }
        };

        let mut handshake = gix_protocol::handshake(
            &mut self.transport.inner,
            gix_transport::Service::UploadPack,
            authenticate,
            options.handshake_parameters,
            &mut progress,
        )
        .await?;

        let context = fetch::refmap::init::Context {
            fetch_refspecs: self.remote.fetch_specs.clone(),
            extra_refspecs: options.extra_refspecs,
        };
        let fetch_refmap = handshake.prepare_lsrefs_or_extract_refmap(
            self.repo.config.user_agent_tuple(),
            options.prefix_from_spec_as_filter_on_remote,
            context,
        )?;
        let ref_map = fetch_refmap
            .fetch_async(progress, &mut self.transport.inner, self.trace)
            .await?;
        self.handshake = Some(handshake);

        Ok(AsyncFetchPrepare {
            con: Some(self),
            ref_map,
            dry_run: DryRun::No,
            reflog_message: None,
            write_packed_refs: WritePackedRefs::Never,
            shallow: Default::default(),
        })
    }

    /// Perform an asynchronous `git-receive-pack` handshake and resolve push updates (offloading
    /// local ancestry checks onto the repository's [`BlockingExecutor`](crate::BlockingExecutor)).
    pub fn prepare_push<'a>(
        self,
        progress: impl Progress + 'a,
        options: push::Options,
        should_interrupt: &'a AtomicBool,
    ) -> crate::executor::BoxFuture<'a, Result<AsyncPushPrepare<'auth, 'static, T>>>
    where
        'auth: 'a,
        T: 'a,
    {
        Box::pin(self.prepare_push_inner(progress, options, should_interrupt))
    }

    async fn prepare_push_inner(
        mut self,
        mut progress: impl Progress,
        options: push::Options,
        should_interrupt: &AtomicBool,
    ) -> Result<AsyncPushPrepare<'auth, 'static, T>> {
        if should_interrupt.load(Ordering::Relaxed) {
            bail!(cancelled("Push interrupted before handshake"));
        }

        let specs: Vec<gix_refspec::RefSpec> = if !options.extra_refspecs.is_empty() {
            options.extra_refspecs
        } else {
            self.push_specs.clone()
        };
        if specs.is_empty() {
            bail!(validation(
                "Cannot perform a push without any configured or explicit push refspecs"
            ));
        }

        let url = self.transport.inner.to_url().into_owned();
        if self.transport_options.is_none() {
            let local = self.repo.to_thread_local();
            if let Some(opts) = local
                .transport_options(url.as_bstr(), self.remote.name.as_ref().map(remote::Name::as_bstr))
                .or_raise(|| message!("Failed to configure the transport before connecting to {url:?}"))?
            {
                self.transport
                    .inner
                    .configure(&*opts)
                    .or_raise(|| message("Failed to configure the transport layer"))?;
            }
        } else if let Some(config) = self.transport_options.as_ref() {
            self.transport
                .inner
                .configure(&**config)
                .or_raise(|| message("Failed to configure the transport layer"))?;
        }

        let mut credentials_storage;
        let authenticate = match self.authenticate.as_mut() {
            Some(f) => f,
            None => {
                credentials_storage = configured_credentials_for_current_url(self.repo.to_thread_local());
                &mut credentials_storage
            }
        };

        let handshake = gix_protocol::handshake(
            &mut self.transport.inner,
            gix_transport::Service::ReceivePack,
            authenticate,
            options.handshake_parameters,
            &mut progress,
        )
        .await?;

        let remote_refs = push::remote_ref_map(&handshake);
        let repo = self.repo.clone();
        let limits = options.limits;
        let interrupt = Arc::new(AtomicBool::new(should_interrupt.load(Ordering::Relaxed)));
        let updates = if should_interrupt.load(Ordering::Relaxed) {
            bail!(cancelled("Push interrupted before resolving updates"));
        } else {
            run_with_interrupt(&self.repo.blocking_pool(), should_interrupt, &interrupt, move |flag| {
                let local = repo.to_thread_local();
                push::resolve_updates(&local, &specs, &remote_refs, limits, &flag)
            })
            .await?
        };

        Ok(AsyncPushPrepare {
            con: self,
            handshake,
            updates,
            limits: options.limits,
            before_send: None,
        })
    }
}

/// Prepared async fetch holding the remote ref-map and handshake.
pub struct AsyncFetchPrepare<'auth, T>
where
    T: Transport,
{
    con: Option<AsyncConnection<'auth, T>>,
    ref_map: RefMap,
    dry_run: DryRun,
    reflog_message: Option<RefLogMessage>,
    write_packed_refs: WritePackedRefs,
    shallow: fetch::Shallow,
}

impl<'auth, T> AsyncFetchPrepare<'auth, T>
where
    T: Transport,
{
    /// Return the remote ref-map obtained during [`AsyncConnection::prepare_fetch()`].
    pub fn ref_map(&self) -> &RefMap {
        &self.ref_map
    }

    /// Enable or disable dry-run mode (no pack written, no refs updated).
    pub fn with_dry_run(mut self, enabled: bool) -> Self {
        self.dry_run = if enabled { DryRun::Yes } else { DryRun::No };
        self
    }

    /// Control whether fetched ref updates go directly into `packed-refs`.
    pub fn with_write_packed_refs_only(mut self, enabled: bool) -> Self {
        self.write_packed_refs = if enabled {
            WritePackedRefs::Only
        } else {
            WritePackedRefs::Never
        };
        self
    }

    /// Set the reflog message template used when updating refs.
    pub fn with_reflog_message(mut self, reflog_message: RefLogMessage) -> Self {
        self.reflog_message = Some(reflog_message);
        self
    }

    /// Configure shallow fetch behavior.
    pub fn with_shallow(mut self, shallow: fetch::Shallow) -> Self {
        self.shallow = shallow;
        self
    }

    /// Negotiate, receive, and index the pack, then update local tracking references.
    ///
    /// Network I/O stays asynchronously on the caller's executor; negotiation graph lookups,
    /// pack indexing (`gix_pack::Bundle::write_to_directory`), shallow file writes, and reference
    /// transactions offload onto the repository's [`BlockingExecutor`](crate::BlockingExecutor).
    pub fn receive<'a, P>(
        self,
        progress: P,
        should_interrupt: &'a AtomicBool,
    ) -> crate::executor::BoxFuture<'a, Result<fetch::Outcome>>
    where
        'auth: 'a,
        T: 'a,
        P: NestedProgress + Send + 'a,
        P::SubProgress: 'static,
    {
        Box::pin(self.receive_inner(progress, should_interrupt))
    }

    async fn receive_inner<P>(mut self, progress: P, should_interrupt: &AtomicBool) -> Result<fetch::Outcome>
    where
        P: NestedProgress + Send,
        P::SubProgress: 'static,
    {
        if self.ref_map.is_missing_required_mapping() {
            let mut specs = self.ref_map.refspecs.clone();
            specs.extend(self.ref_map.extra_refspecs.clone());
            bail!(validation(format!(
                "None of the refspec(s) {} matched any of the {} refs on the remote",
                specs
                    .iter()
                    .map(|spec| spec.to_ref().instruction().to_bstring().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                self.ref_map.remote_refs.len()
            )));
        }

        let mut con = self.con.take().expect("receive() can only be called once");
        let mut handshake = con.handshake.take().expect("receive() can only be called once");
        let pool = con.repo.blocking_pool();

        // Offload initial config, shallow file read, and alternates resolution.
        let repo_init = con.repo.clone();
        let expected_hash = self.ref_map.object_hash;
        let shallow_opt = self.shallow.clone();
        let init = pool
            .run_result(move || -> Result<FetchInit> {
                let repo = repo_init.to_thread_local();
                let expected_object_hash = repo.object_hash();
                if expected_hash != expected_object_hash {
                    bail!(
                        "Cannot fetch from a remote that uses {} while local repository uses {expected_object_hash} for object hashes".unsupported(),
                        expected_hash
                    );
                }
                let shallow_file = repo.shallow_file()?;
                let expect_change = shallow_opt != fetch::Shallow::NoChange;
                let shallow_lock = expect_change
                    .then(|| {
                        gix_lock::File::acquire_to_update_resource(
                            &shallow_file,
                            gix_lock::acquire::Fail::Immediately,
                            None,
                            repo.config.shared_repository_permissions,
                        )
                        .or_raise(|| message("'shallow' file could not be locked in preparation for writing changes"))
                    })
                    .transpose()?;
                let shallow_commits = gix_shallow::read(&shallow_file)
                    .or_raise(|| message("Could not read 'shallow' file to send current shallow boundary"))?;
                let reject_shallow_remote = Clone::REJECT_SHALLOW
                    .enrich_error(
                        repo.config
                            .resolved
                            .boolean_filter("clone.rejectShallow", &mut repo.filter_config_section()),
                    )
                    .or_raise(|| message("Could not obtain configuration to learn if shallow remotes should be rejected"))?
                    .unwrap_or(false);
                let algorithm = repo
                    .config
                    .resolved
                    .string(Fetch::NEGOTIATION_ALGORITHM)
                    .map(|n| Fetch::NEGOTIATION_ALGORITHM.try_into_negotiation_algorithm(n))
                    .transpose()
                    .with_leniency(repo.config.lenient_config)?
                    .unwrap_or(Algorithm::Consecutive);
                let alternates = repo.objects.store_ref().alternate_db_paths()?;
                let write_pack_options = gix_pack::bundle::write::Options {
                    thread_limit: super::fetch::config::index_threads(&repo)?,
                    index_version: super::fetch::config::pack_index_version(&repo)?,
                    iteration_mode: gix_pack::data::input::Mode::Verify,
                    alloc_limit_bytes: repo.config.alloc_limit_bytes,
                    compression: repo.config.loose_compression,
                    shared_repository_permissions: repo.config.shared_repository_permissions,
                };
                let pack_dir = repo.objects.store_ref().path().join("pack");
                let object_hash = repo.object_hash();
                let shared_repository_permissions = repo.config.shared_repository_permissions;
                Ok(FetchInit {
                    shallow_file,
                    shallow_lock,
                    shallow_commits,
                    reject_shallow_remote,
                    algorithm,
                    alternates,
                    write_pack_options,
                    pack_dir,
                    object_hash,
                    shared_repository_permissions,
                })
            })
            .await?;

        let mut negotiator = OffloadedNegotiate::new(
            con.repo.clone(),
            pool.clone(),
            init.algorithm,
            init.alternates,
            self.ref_map.clone(),
            self.shallow.clone(),
            con.remote.fetch_tags,
        );

        let context = gix_protocol::fetch::Context {
            handshake: &mut handshake,
            transport: &mut con.transport.inner,
            user_agent: con.repo.config.user_agent_tuple(),
            trace_packetlines: con.trace,
        };
        let fetch_options = AsyncFetchOptions {
            shallow_commits: init.shallow_commits.as_ref(),
            shallow: &self.shallow,
            tags: con.remote.fetch_tags,
            reject_shallow_remote: init.reject_shallow_remote,
        };

        let write_pack_bundle_slot: Arc<std::sync::Mutex<Option<gix_pack::bundle::write::Outcome>>> =
            Arc::new(std::sync::Mutex::new(None));
        let write_pack_bundle_writer = Arc::clone(&write_pack_bundle_slot);
        let dry_run = self.dry_run;
        let repo_for_pack = con.repo.clone();
        let pool_for_pack = pool.clone();
        let pack_dir = init.pack_dir;
        let object_hash = init.object_hash;
        let write_pack_options = init.write_pack_options;
        let interrupt_for_pack = Arc::new(AtomicBool::new(should_interrupt.load(Ordering::Relaxed)));
        let interrupt_reader = Arc::clone(&interrupt_for_pack);

        let fetch_fut = Box::pin(gix_protocol::fetch_async(
            &mut negotiator,
            move |async_reader| {
                Box::pin(async move {
                    if matches!(dry_run, DryRun::Yes) {
                        return Ok(false);
                    }
                    let bundle = consume_pack_stream(
                        async_reader,
                        repo_for_pack,
                        pool_for_pack,
                        pack_dir,
                        object_hash,
                        write_pack_options,
                        &interrupt_reader,
                    )
                    .await?;
                    if let Ok(mut guard) = write_pack_bundle_writer.lock() {
                        *guard = Some(bundle);
                    }
                    Ok(true)
                })
            },
            progress,
            should_interrupt,
            context,
            fetch_options,
        ));
        let res = poll_with_interrupt(fetch_fut, should_interrupt, &interrupt_for_pack).await?;
        let mut write_pack_bundle = write_pack_bundle_slot
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());

        let graph_map = negotiator.finish().await;
        let negotiate_outcome = res.as_ref().map(|v| outcome::Negotiate {
            graph: graph_map,
            rounds: v.negotiate.rounds.clone(),
        });

        if matches!(handshake.server_protocol_version, gix_protocol::transport::Protocol::V2) {
            gix_protocol::indicate_end_of_interaction(&mut con.transport.inner, con.trace)
                .await
                .ok();
        }

        // Offload shallow update, ref transaction, and `.keep` cleanup.
        let repo_finish = con.repo.clone();
        let reflog_message = self
            .reflog_message
            .take()
            .unwrap_or_else(|| RefLogMessage::Prefixed { action: "fetch".into() });
        let mappings = self.ref_map.mappings.clone();
        let fetch_refspecs = con.remote.fetch_specs.clone();
        let extra_refspecs = self.ref_map.extra_refspecs.clone();
        let fetch_tags = con.remote.fetch_tags;
        let write_packed_refs = self.write_packed_refs;
        let shallow_updates = res
            .as_ref()
            .map(|o| o.last_response.shallow_updates().to_vec())
            .unwrap_or_default();
        let shallow_file = init.shallow_file;
        let mut shallow_lock = init.shallow_lock;
        let shallow_commits = init.shallow_commits;
        let shared_perms = init.shared_repository_permissions;

        let (update_refs, write_pack_bundle) = pool
            .run_result(move || -> Result<_> {
                let repo = repo_finish.to_thread_local();
                if !shallow_updates.is_empty() {
                    let lock = match shallow_lock.take() {
                        Some(lock) => lock,
                        None => gix_lock::File::acquire_to_update_resource(
                            &shallow_file,
                            gix_lock::acquire::Fail::Immediately,
                            None,
                            shared_perms,
                        )
                        .or_raise(|| message("'shallow' file could not be locked in preparation for writing changes"))?,
                    };
                    gix_shallow::write(lock, shallow_commits, &shallow_updates).or_raise(|| {
                        message("Could not write 'shallow' file to incorporate remote updates after fetching")
                    })?;
                }
                let update_refs = refs::update(
                    &repo,
                    reflog_message,
                    &mappings,
                    &fetch_refspecs,
                    &extra_refspecs,
                    fetch_tags,
                    dry_run,
                    write_packed_refs,
                )?;
                if let Some(bundle) = write_pack_bundle.as_mut()
                    && (!update_refs.edits.is_empty() || bundle.index.num_objects == 0)
                    && let Some(path) = bundle.keep_path.take()
                {
                    std::fs::remove_file(&path)
                        .or_raise(|| message!("Failed to remove .keep file at {:?}", path.display()))?;
                }
                Ok((update_refs, write_pack_bundle))
            })
            .await?;

        Ok(fetch::Outcome {
            handshake,
            ref_map: std::mem::take(&mut self.ref_map),
            status: match write_pack_bundle {
                Some(write_pack_bundle) => fetch::Status::Change {
                    write_pack_bundle,
                    update_refs,
                    negotiate: negotiate_outcome.expect("if we have a pack, we always negotiated it"),
                },
                None => fetch::Status::NoPackReceived {
                    dry_run: matches!(dry_run, DryRun::Yes),
                    negotiate: negotiate_outcome,
                    update_refs,
                },
            },
        })
    }
}

/// Prepared async push holding the `git-receive-pack` handshake and planned reference updates.
pub struct AsyncPushPrepare<'auth, 'hook, T>
where
    T: Transport,
{
    con: AsyncConnection<'auth, T>,
    handshake: gix_protocol::Handshake,
    updates: Vec<push::Update>,
    limits: push::Limits,
    before_send: Option<push::BeforeSendFn<'hook>>,
}

impl<'auth, 'hook, T> AsyncPushPrepare<'auth, 'hook, T>
where
    T: Transport,
{
    /// Return the `git-receive-pack` handshake result.
    pub fn handshake(&self) -> &gix_protocol::Handshake {
        &self.handshake
    }

    /// Return the resolved reference updates planned for this push.
    pub fn updates(&self) -> &[push::Update] {
        &self.updates
    }

    /// Register a hook invoked after building the packfile and immediately before sending
    /// `POST /git-receive-pack`. Returning an error aborts the push before any bytes are sent.
    pub fn with_before_send<'next>(
        self,
        hook: impl FnOnce(&push::PackSummary) -> Result + Send + 'next,
    ) -> AsyncPushPrepare<'auth, 'next, T> {
        AsyncPushPrepare {
            con: self.con,
            handshake: self.handshake,
            updates: self.updates,
            limits: self.limits,
            before_send: Some(Box::new(hook)),
        }
    }

    /// Build the required packfile on the repository's [`BlockingExecutor`](crate::BlockingExecutor),
    /// invoke any `before_send` hook, transmit the commands and packfile asynchronously, and return
    /// the parsed remote response.
    pub fn send<'a>(
        self,
        progress: impl Progress + 'a,
        should_interrupt: &'a AtomicBool,
    ) -> crate::executor::BoxFuture<'a, Result<push::Outcome>>
    where
        'auth: 'a,
        'hook: 'a,
        T: 'a,
    {
        Box::pin(self.send_inner(progress, should_interrupt))
    }

    async fn send_inner(mut self, _progress: impl Progress, should_interrupt: &AtomicBool) -> Result<push::Outcome> {
        if should_interrupt.load(Ordering::Relaxed) {
            bail!(cancelled("Push interrupted before sending pack"));
        }

        if let Some(rejected) = self
            .updates
            .iter()
            .find(|u| u.plan == push::UpdatePlan::RejectedNonFastForward)
        {
            bail!(validation(format!(
                "Refused non-fast-forward push to '{}' (force push is not enabled)",
                rejected.remote_ref_name
            )));
        }

        let actionable: Vec<&push::Update> = self
            .updates
            .iter()
            .filter(|u| u.plan != push::UpdatePlan::UpToDate)
            .collect();
        if actionable.is_empty() {
            return Ok(push::Outcome {
                handshake: self.handshake,
                updates: self.updates,
                status: push::Status::UpToDate,
            });
        }

        let commands: Vec<gix_protocol::push::Command> = actionable
            .iter()
            .map(|u| gix_protocol::push::Command {
                old: u.old,
                new: u.new,
                remote_ref_name: u.remote_ref_name.clone(),
            })
            .collect();

        let needs_pack = commands.iter().any(|cmd| !cmd.new.is_null());
        let (pack_bytes, pack_summary) = if needs_pack {
            let new_tips: Vec<ObjectId> = commands
                .iter()
                .filter(|cmd| !cmd.new.is_null())
                .map(|cmd| cmd.new)
                .collect();
            let remote_tips = push::collect_remote_tips(&self.handshake);
            let repo = self.con.repo.clone();
            let limits = self.limits;
            let interrupt = Arc::new(AtomicBool::new(should_interrupt.load(Ordering::Relaxed)));
            run_with_interrupt(
                &self.con.repo.blocking_pool(),
                should_interrupt,
                &interrupt,
                move |flag| -> Result<(Vec<u8>, push::PackSummary)> {
                    let local = repo.to_thread_local();
                    let object_ids = push::pack::collect_objects(&local, &new_tips, &remote_tips, limits, &flag)?;
                    let mut bytes = Vec::new();
                    let summary = push::pack::write_pack(&local, &object_ids, limits, &flag, &mut bytes)?;
                    Ok((bytes, summary))
                },
            )
            .await?
        } else {
            (Vec::new(), push::PackSummary::default())
        };

        if let Some(before_send) = self.before_send.take() {
            before_send(&pack_summary)?;
        }

        let user_agent = self.con.repo.config.user_agent_tuple().1;
        let response = gix_protocol::push::send_pack_async(
            &mut self.con.transport.inner,
            &self.handshake,
            &commands,
            user_agent.as_deref(),
            self.con.trace,
            should_interrupt,
            move |writer| {
                Box::pin(async move {
                    writer
                        .write_all(&pack_bytes)
                        .await
                        .or_raise(|| message("Failed to transmit push packfile"))
                })
            },
        )
        .await?;

        Ok(push::Outcome {
            handshake: self.handshake,
            updates: self.updates,
            status: push::Status::Sent {
                response,
                pack: pack_summary,
            },
        })
    }
}

struct FetchInit {
    shallow_file: PathBuf,
    shallow_lock: Option<gix_lock::File>,
    shallow_commits: Option<nonempty::NonEmpty<ObjectId>>,
    reject_shallow_remote: bool,
    algorithm: Algorithm,
    alternates: Vec<PathBuf>,
    write_pack_options: gix_pack::bundle::write::Options,
    pack_dir: PathBuf,
    object_hash: gix_hash::Kind,
    shared_repository_permissions: gix_fs::SharedPermissions,
}

struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Forward cancellation from a borrowed `&AtomicBool` into an `Arc<AtomicBool>` owned by a
/// blocking worker task, ensuring the worker observes cancellation promptly even if the awaiting
/// future is dropped.
async fn run_with_interrupt<T, F>(
    pool: &BlockingPool,
    caller_interrupt: &AtomicBool,
    worker_interrupt: &Arc<AtomicBool>,
    work: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(Arc<AtomicBool>) -> Result<T> + Send + 'static,
{
    let flag = Arc::clone(worker_interrupt);
    let fut = pool.run_result(move || work(flag));
    poll_with_interrupt(fut, caller_interrupt, worker_interrupt).await
}

/// Poll `fut` while mirroring `caller_interrupt` into `worker_interrupt` on every poll, and
/// setting `worker_interrupt` if the returned future is dropped before completing.
async fn poll_with_interrupt<T>(
    fut: impl std::future::Future<Output = T>,
    caller_interrupt: &AtomicBool,
    worker_interrupt: &Arc<AtomicBool>,
) -> T {
    if caller_interrupt.load(Ordering::Relaxed) {
        worker_interrupt.store(true, Ordering::Relaxed);
    }
    let guard = CancelOnDrop(Arc::clone(worker_interrupt));
    let mut fut = std::pin::pin!(fut);
    let res = std::future::poll_fn(|cx| {
        if caller_interrupt.load(Ordering::Relaxed) {
            worker_interrupt.store(true, Ordering::Relaxed);
        }
        fut.as_mut().poll(cx)
    })
    .await;
    // Completed normally: disarm cancellation guard before dropping.
    std::mem::forget(guard);
    res
}

/// Stream the received pack asynchronously into `gix_pack::Bundle::write_to_directory`.
///
/// When a [`BlockingExecutor`](crate::BlockingExecutor) is configured, reads from `async_reader`
/// concurrently on the caller's async task and feeds a bounded 256 KiB pipe whose blocking consumer
/// runs `write_to_directory` on the executor. When `None` (inline), drains the async stream into a
/// temporary file (or memory buffer for small packs) and indexes it inline without ever calling
/// `futures_lite::io::BlockOn`.
async fn consume_pack_stream(
    async_reader: &mut (dyn AsyncBufRead + Unpin + Send),
    repo: ThreadSafeRepository,
    pool: BlockingPool,
    pack_dir: PathBuf,
    object_hash: gix_hash::Kind,
    write_pack_options: gix_pack::bundle::write::Options,
    should_interrupt: &AtomicBool,
) -> Result<gix_pack::bundle::write::Outcome> {
    if pool.is_inline() {
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 32 * 1024];
        loop {
            if should_interrupt.load(Ordering::Relaxed) {
                bail!(cancelled("Fetch pack download interrupted"));
            }
            let n = async_reader
                .read(&mut chunk)
                .await
                .or_raise(|| message("Failed to read pack stream from remote"))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let local = repo.to_thread_local();
        let mut cursor = io::Cursor::new(buf);
        return gix_pack::Bundle::write_to_directory(
            &mut cursor,
            Some(&pack_dir),
            &mut gix_utils::progress::Discard,
            should_interrupt,
            Some(Box::new(local.objects)),
            object_hash,
            write_pack_options,
        )
        .or_raise(|| message("Failed to write the received pack"));
    }

    let worker_interrupt = Arc::new(AtomicBool::new(should_interrupt.load(Ordering::Relaxed)));
    let (mut pipe_writer, mut pipe_reader) = pipe::bounded(pipe::DEFAULT_CAPACITY, Arc::clone(&worker_interrupt));
    let worker_flag = Arc::clone(&worker_interrupt);

    // Spawn the blocking pack writer/indexer immediately so it runs concurrently with async network reads.
    let writer_fut = pool.run_result(move || -> Result<gix_pack::bundle::write::Outcome> {
        let local = repo.to_thread_local();
        gix_pack::Bundle::write_to_directory(
            &mut pipe_reader,
            Some(&pack_dir),
            &mut gix_utils::progress::Discard,
            &worker_flag,
            Some(Box::new(local.objects)),
            object_hash,
            write_pack_options,
        )
        .or_raise(|| message("Failed to write the received pack"))
    });

    // Pump async network bytes into the bounded pipe while driving the blocking task future.
    let pump_fut = async {
        let mut chunk = vec![0u8; 32 * 1024];
        loop {
            if should_interrupt.load(Ordering::Relaxed) {
                worker_interrupt.store(true, Ordering::Relaxed);
                pipe_writer.close_err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Fetch pack download interrupted",
                ));
                return Err(cancelled("Fetch pack download interrupted").raise());
            }
            match async_reader.read(&mut chunk).await {
                Ok(0) => {
                    pipe_writer.close_ok();
                    return Ok(());
                }
                Ok(n) => {
                    if let Err(err) = pipe_writer.write_all(&chunk[..n]).await {
                        // Reader closed early (for example, pack verification error); let the
                        // worker's concrete error surface below.
                        if err.kind() == io::ErrorKind::BrokenPipe {
                            return Ok(());
                        }
                        return Err(err.and_raise(message("Failed to forward pack stream to indexer")));
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    let kind = err.kind();
                    pipe_writer.close_err(err);
                    return Err(io::Error::new(kind, msg).and_raise(message("Failed to read pack stream from remote")));
                }
            }
        }
    };

    let (pump_res, writer_res) =
        poll_with_interrupt(futures_join(pump_fut, writer_fut), should_interrupt, &worker_interrupt).await;
    match writer_res {
        Ok(bundle) => {
            pump_res?;
            Ok(bundle)
        }
        Err(writer_err) => Err(writer_err),
    }
}

/// Minimal `futures::future::join` without adding a dependency to `gix`.
async fn futures_join<F1, F2, T1, T2>(f1: F1, f2: F2) -> (T1, T2)
where
    F1: std::future::Future<Output = T1>,
    F2: std::future::Future<Output = T2>,
{
    let mut f1 = std::pin::pin!(f1);
    let mut f2 = std::pin::pin!(f2);
    let mut out1: Option<T1> = None;
    let mut out2: Option<T2> = None;
    std::future::poll_fn(|cx| {
        if out1.is_none()
            && let std::task::Poll::Ready(v) = f1.as_mut().poll(cx)
        {
            out1 = Some(v);
        }
        if out2.is_none()
            && let std::task::Poll::Ready(v) = f2.as_mut().poll(cx)
        {
            out2 = Some(v);
        }
        if out1.is_some() && out2.is_some() {
            std::task::Poll::Ready((out1.take().expect("ready"), out2.take().expect("ready")))
        } else {
            std::task::Poll::Pending
        }
    })
    .await
}

/// Offloaded implementation of [`AsyncNegotiate`].
///
/// For [`Algorithm::Noop`] (stateless), every step runs as an independent offloaded task so zero
/// blocking threads are held across HTTP round-trips. For stateful algorithms (`Consecutive` /
/// `Skipping`), a dedicated negotiation worker holds the non-`Send` `Box<dyn Negotiator>` +
/// `Graph` only across the negotiation rounds and exits as soon as negotiation completes.
struct OffloadedNegotiate {
    repo: ThreadSafeRepository,
    pool: BlockingPool,
    algorithm: Algorithm,
    alternates: Vec<PathBuf>,
    ref_map: RefMap,
    shallow: fetch::Shallow,
    tags: fetch::Tags,
    graph_map: gix_negotiate::IdMap,
    stateful: Option<StatefulNegotiatorHandle>,
}

impl OffloadedNegotiate {
    fn new(
        repo: ThreadSafeRepository,
        pool: BlockingPool,
        algorithm: Algorithm,
        alternates: Vec<PathBuf>,
        ref_map: RefMap,
        shallow: fetch::Shallow,
        tags: fetch::Tags,
    ) -> Self {
        Self {
            repo,
            pool,
            algorithm,
            alternates,
            ref_map,
            shallow,
            tags,
            graph_map: gix_negotiate::IdMap::default(),
            stateful: None,
        }
    }

    async fn finish(mut self) -> gix_negotiate::IdMap {
        if let Some(handle) = self.stateful.take() {
            handle.finish().await
        } else {
            self.graph_map
        }
    }
}

#[gix_protocol::async_trait::async_trait]
impl AsyncNegotiate for OffloadedNegotiate {
    async fn mark_complete_and_common_ref(&mut self) -> Result<negotiate::Action> {
        if self.algorithm == Algorithm::Noop {
            let repo = self.repo.clone();
            let alternates = std::mem::take(&mut self.alternates);
            let ref_map = self.ref_map.clone();
            let shallow = self.shallow.clone();
            let tags = self.tags;
            let (action, map) = self
                .pool
                .run_result(move || -> Result<(negotiate::Action, gix_negotiate::IdMap)> {
                    let mut graph_repo = repo.to_thread_local();
                    graph_repo.objects.refresh = RefreshMode::Never;
                    graph_repo.objects.unset_object_cache();
                    let cache = graph_repo.commit_graph_if_enabled().ok().flatten();
                    let mut graph = graph_repo.revision_graph(cache.as_ref());
                    let mut negotiator = Algorithm::Noop.into_negotiator();
                    let open_options = graph_repo.options.clone_with_trust();
                    let action = negotiate::mark_complete_and_common_ref(
                        &graph_repo.objects,
                        &graph_repo.refs,
                        move || {
                            Ok(alternates
                                .into_iter()
                                .filter_map(move |path| {
                                    path.ancestors().nth(1).and_then(|git_dir| {
                                        crate::open_opts(git_dir, open_options.clone_without_trust()).ok()
                                    })
                                })
                                .map(|r| (r.refs, r.objects)))
                        },
                        negotiator.as_mut(),
                        &mut graph,
                        &ref_map,
                        &shallow,
                        negotiate::make_refmapping_ignore_predicate(tags, &ref_map),
                    )?;
                    Ok((action, graph.detach()))
                })
                .await?;
            self.graph_map = map;
            return Ok(action);
        }

        let mut handle = StatefulNegotiatorHandle::start(
            self.repo.clone(),
            self.pool.clone(),
            self.algorithm,
            std::mem::take(&mut self.alternates),
            self.ref_map.clone(),
            self.shallow.clone(),
            self.tags,
        );
        let action = handle.mark_complete_and_common_ref().await?;
        self.stateful = Some(handle);
        Ok(action)
    }

    async fn add_wants(&mut self, arguments: &mut Arguments, remote_ref_target_known: &[bool]) -> Result<bool> {
        if let Some(handle) = &mut self.stateful {
            let owned_args = std::mem::replace(arguments, Arguments::new(Default::default(), Vec::new(), false));
            let (updated_args, has_want) = handle.add_wants(owned_args, remote_ref_target_known.to_vec()).await?;
            *arguments = updated_args;
            return Ok(has_want);
        }
        let repo = self.repo.clone();
        let ref_map = self.ref_map.clone();
        let shallow = self.shallow.clone();
        let tags = self.tags;
        let known = remote_ref_target_known.to_vec();
        let owned_args = std::mem::replace(arguments, Arguments::new(Default::default(), Vec::new(), false));
        let (updated_args, has_want) = self
            .pool
            .run(move || {
                let mut graph_repo = repo.to_thread_local();
                graph_repo.objects.refresh = RefreshMode::Never;
                graph_repo.objects.unset_object_cache();
                let mut args = owned_args;
                let has_want = negotiate::add_wants(
                    &graph_repo.objects,
                    &mut args,
                    &ref_map,
                    &known,
                    &shallow,
                    negotiate::make_refmapping_ignore_predicate(tags, &ref_map),
                );
                (args, has_want)
            })
            .await?;
        *arguments = updated_args;
        Ok(has_want)
    }

    async fn one_round(
        &mut self,
        state: &mut negotiate::one_round::State,
        arguments: &mut Arguments,
        previous_response: Option<&gix_protocol::fetch::Response>,
    ) -> Result<(negotiate::Round, bool)> {
        if let Some(handle) = &mut self.stateful {
            let owned_state = state.clone();
            let owned_args = std::mem::replace(arguments, Arguments::new(Default::default(), Vec::new(), false));
            let prev = previous_response.cloned();
            let (next_state, next_args, round, is_done) = handle.one_round(owned_state, owned_args, prev).await?;
            *state = next_state;
            *arguments = next_args;
            return Ok((round, is_done));
        }
        // Stateless `Noop` negotiator never queries the commit graph for `have` lines.
        let repo = self.repo.clone();
        let mut owned_state = state.clone();
        let mut owned_args = std::mem::replace(arguments, Arguments::new(Default::default(), Vec::new(), false));
        let prev = previous_response.cloned();
        let (next_state, next_args, round, is_done) = self
            .pool
            .run_result(move || -> Result<_> {
                let mut graph_repo = repo.to_thread_local();
                graph_repo.objects.refresh = RefreshMode::Never;
                graph_repo.objects.unset_object_cache();
                let mut graph = graph_repo.revision_graph(None);
                let mut negotiator = Algorithm::Noop.into_negotiator();
                let (round, is_done) = negotiate::one_round(
                    negotiator.as_mut(),
                    &mut graph,
                    &mut owned_state,
                    &mut owned_args,
                    prev.as_ref(),
                )?;
                Ok((owned_state, owned_args, round, is_done))
            })
            .await?;
        *state = next_state;
        *arguments = next_args;
        Ok((round, is_done))
    }
}

enum NegotiateCmd {
    MarkComplete(ReplySlot<Result<negotiate::Action>>),
    AddWants {
        arguments: Arguments,
        known: Vec<bool>,
        reply: ReplySlot<(Arguments, bool)>,
    },
    OneRound {
        state: negotiate::one_round::State,
        arguments: Arguments,
        previous: Option<gix_protocol::fetch::Response>,
        reply: ReplySlot<Result<(negotiate::one_round::State, Arguments, negotiate::Round, bool)>>,
    },
    Finish(ReplySlot<gix_negotiate::IdMap>),
}

struct ReplySlot<T> {
    inner: Arc<std::sync::Mutex<(Option<T>, Option<std::task::Waker>)>>,
}

impl<T> ReplySlot<T> {
    fn pair() -> (Self, ReplyReceiver<T>) {
        let inner = Arc::new(std::sync::Mutex::new((None, None)));
        (
            Self {
                inner: Arc::clone(&inner),
            },
            ReplyReceiver { inner },
        )
    }

    fn send(self, value: T) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.0 = Some(value);
            if let Some(waker) = guard.1.take() {
                waker.wake();
            }
        }
    }
}

struct ReplyReceiver<T> {
    inner: Arc<std::sync::Mutex<(Option<T>, Option<std::task::Waker>)>>,
}

impl<T> std::future::Future for ReplyReceiver<T> {
    type Output = Option<T>;

    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
        let Ok(mut guard) = self.inner.lock() else {
            return std::task::Poll::Ready(None);
        };
        if let Some(value) = guard.0.take() {
            return std::task::Poll::Ready(Some(value));
        }
        if Arc::strong_count(&self.inner) == 1 {
            return std::task::Poll::Ready(None);
        }
        guard.1 = Some(cx.waker().clone());
        std::task::Poll::Pending
    }
}

struct StatefulNegotiatorHandle {
    tx: Option<std::sync::mpsc::SyncSender<NegotiateCmd>>,
    worker: Option<crate::executor::BoxFuture<'static, Result<()>>>,
}

impl StatefulNegotiatorHandle {
    fn start(
        repo: ThreadSafeRepository,
        pool: BlockingPool,
        algorithm: Algorithm,
        alternates: Vec<PathBuf>,
        ref_map: RefMap,
        shallow: fetch::Shallow,
        tags: fetch::Tags,
    ) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<NegotiateCmd>(1);
        let worker_fut = Box::pin(async move {
            let run = move || {
                let mut graph_repo = repo.to_thread_local();
                graph_repo.objects.refresh = RefreshMode::Never;
                graph_repo.objects.unset_object_cache();
                let cache = graph_repo.commit_graph_if_enabled().ok().flatten();
                let mut graph = graph_repo.revision_graph(cache.as_ref());
                let mut negotiator = algorithm.into_negotiator();
                let mut alternates_opt = Some(alternates);
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        NegotiateCmd::MarkComplete(reply) => {
                            let alts = alternates_opt.take().unwrap_or_default();
                            let open_options = graph_repo.options.clone_with_trust();
                            let res = negotiate::mark_complete_and_common_ref(
                                &graph_repo.objects,
                                &graph_repo.refs,
                                move || {
                                    Ok(alts
                                        .into_iter()
                                        .filter_map(move |path| {
                                            path.ancestors().nth(1).and_then(|git_dir| {
                                                crate::open_opts(git_dir, open_options.clone_without_trust()).ok()
                                            })
                                        })
                                        .map(|r| (r.refs, r.objects)))
                                },
                                negotiator.as_mut(),
                                &mut graph,
                                &ref_map,
                                &shallow,
                                negotiate::make_refmapping_ignore_predicate(tags, &ref_map),
                            );
                            reply.send(res);
                        }
                        NegotiateCmd::AddWants {
                            mut arguments,
                            known,
                            reply,
                        } => {
                            let has_want = negotiate::add_wants(
                                &graph_repo.objects,
                                &mut arguments,
                                &ref_map,
                                &known,
                                &shallow,
                                negotiate::make_refmapping_ignore_predicate(tags, &ref_map),
                            );
                            reply.send((arguments, has_want));
                        }
                        NegotiateCmd::OneRound {
                            mut state,
                            mut arguments,
                            previous,
                            reply,
                        } => {
                            let res = negotiate::one_round(
                                negotiator.as_mut(),
                                &mut graph,
                                &mut state,
                                &mut arguments,
                                previous.as_ref(),
                            )
                            .map(|(round, is_done)| (state, arguments, round, is_done));
                            reply.send(res);
                        }
                        NegotiateCmd::Finish(reply) => {
                            reply.send(graph.detach());
                            break;
                        }
                    }
                }
            };
            if pool.is_inline() {
                std::thread::spawn(run);
                Ok(())
            } else {
                pool.run(run).await
            }
        });
        Self {
            tx: Some(tx),
            worker: Some(worker_fut),
        }
    }

    async fn send_cmd<R>(&mut self, make_cmd: impl FnOnce(ReplySlot<R>) -> NegotiateCmd) -> Result<R> {
        let (slot, mut rx) = ReplySlot::pair();
        let Some(tx) = &self.tx else {
            bail!(message("Negotiation worker already terminated"));
        };
        tx.send(make_cmd(slot))
            .map_err(|_| message("Negotiation worker channel closed").raise())?;
        // Drive the worker future alongside awaiting the reply so lazy `BlockingExecutor` futures
        // actually start and any executor error surfaces immediately without hanging.
        std::future::poll_fn(|cx| {
            if let Some(worker) = self.worker.as_mut()
                && let std::task::Poll::Ready(res) = worker.as_mut().poll(cx)
            {
                self.worker = None;
                if let Err(err) = res {
                    return std::task::Poll::Ready(Err(err));
                }
            }
            match std::pin::Pin::new(&mut rx).poll(cx) {
                std::task::Poll::Ready(Some(value)) => std::task::Poll::Ready(Ok(value)),
                std::task::Poll::Ready(None) => {
                    std::task::Poll::Ready(Err(message("Negotiation worker exited without replying").raise()))
                }
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        })
        .await
    }

    async fn mark_complete_and_common_ref(&mut self) -> Result<negotiate::Action> {
        self.send_cmd(NegotiateCmd::MarkComplete).await?
    }

    async fn add_wants(&mut self, arguments: Arguments, known: Vec<bool>) -> Result<(Arguments, bool)> {
        self.send_cmd(|reply| NegotiateCmd::AddWants {
            arguments,
            known,
            reply,
        })
        .await
    }

    async fn one_round(
        &mut self,
        state: negotiate::one_round::State,
        arguments: Arguments,
        previous: Option<gix_protocol::fetch::Response>,
    ) -> Result<(negotiate::one_round::State, Arguments, negotiate::Round, bool)> {
        self.send_cmd(|reply| NegotiateCmd::OneRound {
            state,
            arguments,
            previous,
            reply,
        })
        .await?
    }

    async fn finish(mut self) -> gix_negotiate::IdMap {
        let map = if let Some(tx) = self.tx.take() {
            let (slot, mut rx) = ReplySlot::pair();
            if tx.send(NegotiateCmd::Finish(slot)).is_ok() {
                std::future::poll_fn(|cx| {
                    if let Some(worker) = self.worker.as_mut()
                        && worker.as_mut().poll(cx).is_ready()
                    {
                        self.worker = None;
                    }
                    std::pin::Pin::new(&mut rx).poll(cx)
                })
                .await
                .unwrap_or_default()
            } else {
                gix_negotiate::IdMap::default()
            }
        } else {
            gix_negotiate::IdMap::default()
        };
        if let Some(worker) = self.worker.take() {
            let _ = worker.await;
        }
        map
    }
}

impl Drop for StatefulNegotiatorHandle {
    fn drop(&mut self) {
        self.tx.take();
    }
}
