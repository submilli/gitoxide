//! High-level `git-receive-pack` push support (blocking and async).
use std::{collections::HashMap, sync::atomic::AtomicBool};
#[cfg(feature = "blocking-network-client")]
use std::sync::atomic::Ordering;

use gix_error::{ResultExt, bail, message, validation};
use gix_hash::ObjectId;
#[cfg(feature = "blocking-network-client")]
use gix_error::cancelled;
#[cfg(feature = "blocking-network-client")]
use gix_transport::client::blocking_io::Transport;
#[cfg(feature = "blocking-network-client")]
use gix_utils::progress::Progress;

use crate::{Result, bstr::BString};
#[cfg(feature = "blocking-network-client")]
use crate::remote::{Connection, connection::ConnectionDetached};

pub(crate) mod pack;

/// Resource limits enforced locally during push planning and pack generation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum number of objects visited or packed.
    pub max_objects: Option<usize>,
    /// Maximum uncompressed size of any single packed object in bytes.
    pub max_object_bytes: Option<u64>,
    /// Maximum total encoded packfile size in bytes.
    pub max_pack_bytes: Option<u64>,
}

/// Options for [`Connection::prepare_push()`].
#[derive(Debug, Default, Clone)]
pub struct Options {
    /// Explicit push refspecs, such as `refs/heads/main:refs/heads/main`.
    /// When empty, the remote's configured push refspecs are used.
    pub extra_refspecs: Vec<gix_refspec::RefSpec>,
    /// Extra handshake parameters `(name, optional value)` sent during discovery.
    pub handshake_parameters: Vec<(String, Option<String>)>,
    /// Optional resource limits applied during object selection and pack generation.
    pub limits: Limits,
}

/// Planned action for a single pushed reference after handshake discovery and local ancestry checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdatePlan {
    /// Create a reference that does not exist on the remote.
    Create,
    /// Advance an existing remote reference via fast-forward.
    FastForward,
    /// Overwrite an existing remote reference because the push refspec explicitly requested force (`+`).
    ForcedUpdate,
    /// Delete an existing remote reference (empty source in push refspec).
    Delete,
    /// Remote already points to the target object ID; no network update needed.
    UpToDate,
    /// Refused locally because the remote reference does not fast-forward and force was not requested.
    RejectedNonFastForward,
}

/// A resolved reference update planned by [`Connection::prepare_push()`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    /// Local reference name that supplied [`Self::new`], or `None` for a deletion.
    pub local_ref_name: Option<BString>,
    /// Destination reference name on the remote, such as `refs/heads/main`.
    pub remote_ref_name: BString,
    /// Object ID currently advertised by the remote, or null when creating a new reference.
    pub old: ObjectId,
    /// Target object ID to push, or null when deleting a reference.
    pub new: ObjectId,
    /// Whether the push refspec explicitly permitted non-fast-forward updates (`+`).
    pub force: bool,
    /// Local classification of this update.
    pub plan: UpdatePlan,
}

/// Summary of the packfile generated for a push.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PackSummary {
    /// Number of objects written into the packfile.
    pub num_objects: usize,
    /// Total encoded packfile size in bytes (including header and trailer).
    pub pack_bytes: u64,
    /// Sum of uncompressed object payload sizes packed.
    pub inflated_bytes: u64,
}

/// High-level status of a completed push operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Every requested reference was already up-to-date on the remote; no pack was sent.
    UpToDate,
    /// Commands (and any needed packfile) were sent to `git-receive-pack` and its response was parsed.
    Sent {
        /// Parsed `report-status` response from the remote.
        response: gix_protocol::push::Response,
        /// Summary of the packfile sent (zeroed for delete-only pushes).
        pack: PackSummary,
    },
}

/// Result returned by [`Prepare::send()`].
#[derive(Debug, Clone)]
pub struct Outcome {
    /// Handshake result from `git-receive-pack` discovery.
    pub handshake: gix_protocol::Handshake,
    /// All resolved reference updates evaluated for this push.
    pub updates: Vec<Update>,
    /// Whether updates were sent or already up-to-date.
    pub status: Status,
}

/// Hook invoked after building the packfile and immediately before sending `POST /git-receive-pack`.
#[cfg(feature = "blocking-network-client")]
pub type BeforeSendFn<'a> = Box<dyn FnOnce(&PackSummary) -> Result + 'a>;

/// Async-compatible `Send` hook invoked after building the packfile and immediately before sending
/// `POST /git-receive-pack`.
#[cfg(all(feature = "async-network-client", not(feature = "blocking-network-client")))]
pub type BeforeSendFn<'a> = Box<dyn FnOnce(&PackSummary) -> Result + Send + 'a>;

/// A prepared push holding the `git-receive-pack` handshake and planned reference updates.
#[cfg(feature = "blocking-network-client")]
pub struct Prepare<'auth, 'repo, 'hook, T>
where
    T: Transport,
{
    con: ConnectionDetached<'auth, T>,
    repo: &'repo crate::Repository,
    handshake: gix_protocol::Handshake,
    updates: Vec<Update>,
    limits: Limits,
    before_send: Option<BeforeSendFn<'hook>>,
}

#[cfg(feature = "blocking-network-client")]
impl<'auth, 'repo, T> Connection<'_, 'auth, 'repo, T>
where
    T: Transport,
{
    /// Perform a `git-receive-pack` handshake with the remote, resolve push refspecs against
    /// local and remote references, and check fast-forward requirements before sending anything.
    pub fn prepare_push(
        self,
        progress: impl Progress,
        options: Options,
        should_interrupt: &AtomicBool,
    ) -> Result<Prepare<'auth, 'repo, 'static, T>> {
        let repo = self.remote.repo;
        let configured_push_specs = self.remote.refspecs(crate::remote::Direction::Push).to_vec();
        self.into_detached()
            .prepare_push(repo, configured_push_specs, progress, options, should_interrupt)
    }
}

#[cfg(feature = "blocking-network-client")]
impl<'auth, T> ConnectionDetached<'auth, T>
where
    T: Transport,
{
    fn prepare_push<'repo>(
        mut self,
        repo: &'repo crate::Repository,
        configured_push_specs: Vec<gix_refspec::RefSpec>,
        mut progress: impl Progress,
        options: Options,
        should_interrupt: &AtomicBool,
    ) -> Result<Prepare<'auth, 'repo, 'static, T>> {
        if should_interrupt.load(Ordering::Relaxed) {
            bail!(cancelled("Push interrupted before handshake"));
        }

        let specs: Vec<gix_refspec::RefSpec> = if !options.extra_refspecs.is_empty() {
            options.extra_refspecs
        } else {
            configured_push_specs
        };
        if specs.is_empty() {
            bail!(validation(
                "Cannot perform a push without any configured or explicit push refspecs"
            ));
        }

        let mut credentials_storage;
        let url = self.transport.inner.to_url();
        let authenticate = match self.authenticate.as_mut() {
            Some(f) => f,
            None => {
                credentials_storage = self.configured_credentials_for_current_url(repo);
                &mut credentials_storage
            }
        };

        if self.transport_options.is_none() {
            self.transport_options = repo
                .transport_options(url.as_ref(), self.remote.name().map(crate::remote::Name::as_bstr))
                .or_raise(|| message!("Failed to configure the transport before connecting to {url:?}"))?;
        }
        if let Some(config) = self.transport_options.as_ref() {
            self.transport
                .inner
                .configure(&**config)
                .or_raise(|| message("Failed to configure the transport layer"))?;
        }

        let handshake = gix_protocol::handshake(
            &mut self.transport.inner,
            gix_transport::Service::ReceivePack,
            authenticate,
            options.handshake_parameters,
            &mut progress,
        )?;

        let remote_refs = remote_ref_map(&handshake);
        let updates = resolve_updates(repo, &specs, &remote_refs, options.limits, should_interrupt)?;

        Ok(Prepare {
            con: self,
            repo,
            handshake,
            updates,
            limits: options.limits,
            before_send: None,
        })
    }
}

#[cfg(feature = "blocking-network-client")]
impl<'auth, 'repo, T> Prepare<'auth, 'repo, '_, T>
where
    T: Transport,
{
    /// Return the `git-receive-pack` handshake result, including advertised remote references and capabilities.
    pub fn handshake(&self) -> &gix_protocol::Handshake {
        &self.handshake
    }

    /// Return the resolved reference updates planned for this push.
    pub fn updates(&self) -> &[Update] {
        &self.updates
    }

    /// Register a callback invoked after the packfile is built and immediately before the
    /// `git-receive-pack` request is transmitted. Returning an error aborts the push before
    /// any bytes are sent to the remote.
    pub fn with_before_send<'next>(
        self,
        hook: impl FnOnce(&PackSummary) -> Result + 'next,
    ) -> Prepare<'auth, 'repo, 'next, T> {
        Prepare {
            con: self.con,
            repo: self.repo,
            handshake: self.handshake,
            updates: self.updates,
            limits: self.limits,
            before_send: Some(Box::new(hook)),
        }
    }

    /// Build the required packfile, invoke any `before_send` hook, transmit the commands and packfile
    /// to `git-receive-pack`, and return the parsed remote response.
    pub fn send(mut self, _progress: impl Progress, should_interrupt: &AtomicBool) -> Result<Outcome> {
        if should_interrupt.load(Ordering::Relaxed) {
            bail!(cancelled("Push interrupted before sending pack"));
        }

        if let Some(rejected) = self
            .updates
            .iter()
            .find(|u| u.plan == UpdatePlan::RejectedNonFastForward)
        {
            bail!(validation(format!(
                "Refused non-fast-forward push to '{}' (force push is not enabled)",
                rejected.remote_ref_name
            )));
        }

        let actionable: Vec<&Update> = self.updates.iter().filter(|u| u.plan != UpdatePlan::UpToDate).collect();
        if actionable.is_empty() {
            return Ok(Outcome {
                handshake: self.handshake,
                updates: self.updates,
                status: Status::UpToDate,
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
            let remote_tips = collect_remote_tips(&self.handshake);
            let object_ids = pack::collect_objects(self.repo, &new_tips, &remote_tips, self.limits, should_interrupt)?;
            let mut bytes = Vec::new();
            let summary = pack::write_pack(self.repo, &object_ids, self.limits, should_interrupt, &mut bytes)?;
            (bytes, summary)
        } else {
            (Vec::new(), PackSummary::default())
        };

        if let Some(before_send) = self.before_send.take() {
            before_send(&pack_summary)?;
        }

        let user_agent = self.repo.config.user_agent_tuple().1;

        let response = gix_protocol::push::send_pack(
            &mut self.con.transport.inner,
            &self.handshake,
            &commands,
            user_agent.as_deref(),
            self.con.trace,
            should_interrupt,
            |writer| {
                writer
                    .write_all(&pack_bytes)
                    .or_raise(|| message("Failed to transmit push packfile"))
            },
        )?;

        Ok(Outcome {
            handshake: self.handshake,
            updates: self.updates,
            status: Status::Sent {
                response,
                pack: pack_summary,
            },
        })
    }
}

pub(crate) fn remote_ref_map(handshake: &gix_protocol::Handshake) -> HashMap<BString, ObjectId> {
    let mut map = HashMap::new();
    let Some(refs) = handshake.refs.as_deref() else {
        return map;
    };
    for reference in refs {
        match reference {
            gix_protocol::handshake::Ref::Direct { full_ref_name, object }
            | gix_protocol::handshake::Ref::Symbolic {
                full_ref_name, object, ..
            } => {
                map.insert(full_ref_name.clone(), *object);
            }
            gix_protocol::handshake::Ref::Peeled { full_ref_name, tag, .. } => {
                map.insert(full_ref_name.clone(), *tag);
            }
            gix_protocol::handshake::Ref::Unborn { .. } => {}
        }
    }
    map
}

pub(crate) fn collect_remote_tips(handshake: &gix_protocol::Handshake) -> Vec<ObjectId> {
    let mut tips = Vec::new();
    let Some(refs) = handshake.refs.as_deref() else {
        return tips;
    };
    for reference in refs {
        match reference {
            gix_protocol::handshake::Ref::Direct { object, .. }
            | gix_protocol::handshake::Ref::Symbolic { object, .. } => {
                tips.push(*object);
            }
            gix_protocol::handshake::Ref::Peeled { tag, object, .. } => {
                tips.push(*tag);
                tips.push(*object);
            }
            gix_protocol::handshake::Ref::Unborn { .. } => {}
        }
    }
    tips
}

pub(crate) fn resolve_updates(
    repo: &crate::Repository,
    specs: &[gix_refspec::RefSpec],
    remote_refs: &HashMap<BString, ObjectId>,
    limits: Limits,
    should_interrupt: &AtomicBool,
) -> Result<Vec<Update>> {
    let null_id = ObjectId::null(repo.object_hash());
    let mut updates = Vec::with_capacity(specs.len());

    for spec in specs {
        let instruction = spec.to_ref().instruction();
        match instruction {
            gix_refspec::Instruction::Push(gix_refspec::instruction::Push::Matching {
                src,
                dst,
                allow_non_fast_forward,
            }) => {
                if src.contains(&b'*') || dst.contains(&b'*') {
                    bail!(validation(
                        "Glob push refspecs are not yet supported; specify explicit source and destination refs"
                    ));
                }
                let mut local_ref = repo
                    .find_reference(src)
                    .or_raise(|| message!("Local reference '{}' not found for push", src))?;
                let new_id = local_ref
                    .peel_to_id()
                    .or_raise(|| message!("Failed to resolve local reference '{}'", src))?
                    .detach();
                let dst_name = dst.to_owned();
                let old_id = remote_refs.get(&dst_name).copied().unwrap_or(null_id);
                let plan = classify_update(
                    repo,
                    old_id,
                    new_id,
                    allow_non_fast_forward,
                    limits.max_objects,
                    should_interrupt,
                )?;
                updates.push(Update {
                    local_ref_name: Some(local_ref.name().as_bstr().to_owned()),
                    remote_ref_name: dst_name,
                    old: old_id,
                    new: new_id,
                    force: allow_non_fast_forward,
                    plan,
                });
            }
            gix_refspec::Instruction::Push(gix_refspec::instruction::Push::Delete { ref_or_pattern }) => {
                if ref_or_pattern.contains(&b'*') {
                    bail!(validation("Glob push delete refspecs are not supported"));
                }
                let dst_name = ref_or_pattern.to_owned();
                let old_id = remote_refs.get(&dst_name).copied().unwrap_or(null_id);
                let plan = if old_id.is_null() {
                    UpdatePlan::UpToDate
                } else {
                    UpdatePlan::Delete
                };
                updates.push(Update {
                    local_ref_name: None,
                    remote_ref_name: dst_name,
                    old: old_id,
                    new: null_id,
                    force: false,
                    plan,
                });
            }
            _ => {
                bail!(validation("Unsupported push refspec"));
            }
        }
    }
    Ok(updates)
}

fn classify_update(
    repo: &crate::Repository,
    old_id: ObjectId,
    new_id: ObjectId,
    force: bool,
    max_objects: Option<usize>,
    should_interrupt: &AtomicBool,
) -> Result<UpdatePlan> {
    if old_id == new_id {
        return Ok(UpdatePlan::UpToDate);
    }
    if old_id.is_null() {
        return Ok(UpdatePlan::Create);
    }
    if force {
        return Ok(UpdatePlan::ForcedUpdate);
    }
    if pack::is_ancestor(repo, old_id, new_id, max_objects, should_interrupt)? {
        Ok(UpdatePlan::FastForward)
    } else {
        Ok(UpdatePlan::RejectedNonFastForward)
    }
}
