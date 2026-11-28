//! Low-level primitives for the Git `git-receive-pack` push protocol.
use bstr::{BStr, BString, ByteSlice};
use gix_error::{Result, bail, corruption, validation};
#[cfg(any(feature = "blocking-client", feature = "async-client"))]
use gix_error::{ResultExt, message, unsupported};

/// Maximum payload length of a single Git pkt-line (`65520 - 4` length prefix bytes).
const MAX_PACKETLINE_DATA_LEN: usize = 65_516;

/// Maximum number of `report-status` lines accepted from a remote in one push response.
const MAX_STATUS_LINES: usize = 100_000;

/// Maximum bytes of remote sideband progress/error text retained in [`Response::remote_messages`].
#[cfg(any(feature = "blocking-client", feature = "async-client"))]
const MAX_REMOTE_MESSAGE_BYTES: usize = 64 * 1024;

/// A single reference update command sent to `git-receive-pack`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The expected current object ID on the remote, or the null object ID when creating a reference.
    pub old: gix_hash::ObjectId,
    /// The desired new object ID on the remote, or the null object ID when deleting a reference.
    pub new: gix_hash::ObjectId,
    /// The full reference name on the remote, such as `refs/heads/main`.
    pub remote_ref_name: BString,
}

impl Command {
    /// Return `true` if this command creates a new reference on the remote.
    pub fn is_create(&self) -> bool {
        self.old.is_null() && !self.new.is_null()
    }

    /// Return `true` if this command deletes an existing reference on the remote.
    pub fn is_delete(&self) -> bool {
        !self.old.is_null() && self.new.is_null()
    }

    /// Return `true` if this command updates an existing reference to a new object ID.
    pub fn is_update(&self) -> bool {
        !self.old.is_null() && !self.new.is_null()
    }
}

/// Capabilities negotiated with `git-receive-pack` from its handshake advertisement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// The server supports `report-status` replies after unpacking.
    pub report_status: bool,
    /// The server supports `side-band-64k` multiplexed responses.
    pub side_band_64k: bool,
    /// The server supports legacy `side-band` multiplexed responses.
    pub side_band: bool,
    /// The server accepts `OFS_DELTA` entries inside pushed packs.
    pub ofs_delta: bool,
    /// The server accepts reference deletion commands.
    pub delete_refs: bool,
    /// The server advertises an `agent` capability.
    pub agent: bool,
}

impl Capabilities {
    /// Select the client capabilities to request based on what `server` advertised.
    pub fn negotiate(server: &gix_transport::client::Capabilities) -> Self {
        let mut caps = Self::default();
        for cap in server.iter() {
            match cap.name().as_bytes() {
                b"report-status" => caps.report_status = true,
                b"side-band-64k" => caps.side_band_64k = true,
                b"side-band" => caps.side_band = true,
                b"ofs-delta" => caps.ofs_delta = true,
                b"delete-refs" => caps.delete_refs = true,
                b"agent" => caps.agent = true,
                _ => {}
            }
        }
        caps
    }

    /// Return `true` if either `side-band-64k` or `side-band` will be requested.
    pub fn use_sideband(&self) -> bool {
        self.side_band_64k || self.side_band
    }

    /// Format the client capability tokens sent after the NUL byte on the first command line.
    pub fn format_wire(&self, agent: Option<&str>) -> Vec<String> {
        let mut out = Vec::new();
        if self.report_status {
            out.push("report-status".to_owned());
        }
        if self.side_band_64k {
            out.push("side-band-64k".to_owned());
        } else if self.side_band {
            out.push("side-band".to_owned());
        }
        if self.ofs_delta {
            out.push("ofs-delta".to_owned());
        }
        if self.agent
            && let Some(agent) = agent
            && !agent.is_empty()
            && !agent.bytes().any(|b| b == 0 || b.is_ascii_whitespace())
        {
            out.push(format!("agent={agent}"));
        }
        out
    }
}

/// Per-reference result reported by `git-receive-pack` under `report-status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefStatus {
    /// The remote accepted and updated the reference.
    Ok {
        /// The full reference name on the remote.
        ref_name: BString,
    },
    /// The remote rejected the reference update.
    Rejected {
        /// The full reference name on the remote.
        ref_name: BString,
        /// The rejection reason sent by the remote.
        reason: BString,
    },
}

impl RefStatus {
    /// Return the remote reference name this status applies to.
    pub fn ref_name(&self) -> &BStr {
        match self {
            Self::Ok { ref_name } | Self::Rejected { ref_name, .. } => ref_name.as_bstr(),
        }
    }

    /// Return `true` if the reference update succeeded on the remote.
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok { .. })
    }
}

/// Parsed response from `git-receive-pack`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Whether the remote reported `unpack ok` (or `report-status` was not negotiated).
    pub unpack_ok: bool,
    /// Optional error message reported after `unpack ` when [`Self::unpack_ok`] is `false`.
    pub unpack_message: Option<BString>,
    /// Per-reference update results reported by the remote.
    pub ref_statuses: Vec<RefStatus>,
    /// Bounded remote progress/informational text received on sideband channel 2.
    pub remote_messages: Vec<BString>,
    /// Remote error message received on sideband channel 3, if any.
    pub sideband_error: Option<BString>,
}

impl Response {
    /// Return `true` if unpacking succeeded, no sideband channel-3 error occurred, and every
    /// reported reference update succeeded.
    pub fn is_ok(&self) -> bool {
        self.unpack_ok && self.sideband_error.is_none() && self.ref_statuses.iter().all(RefStatus::is_ok)
    }
}

/// Parse `report-status` lines (`unpack ...`, `ok <ref>`, `ng <ref> <reason>`).
pub fn parse_report_status<'a>(
    lines: impl IntoIterator<Item = &'a BStr>,
) -> Result<(bool, Option<BString>, Vec<RefStatus>)> {
    let mut iter = lines.into_iter();
    let Some(first) = iter.next() else {
        bail!(corruption(
            "receive-pack report-status ended before the unpack status line"
        ));
    };
    let first = first.trim_end_with(|c| c == '\n' || c == '\r');
    let Some(unpack_rest) = first.strip_prefix(b"unpack ") else {
        bail!(corruption(format!(
            "Expected 'unpack <status>' in receive-pack report-status, got {:?}",
            first.as_bstr()
        )));
    };
    let (unpack_ok, unpack_message) = if unpack_rest == b"ok" {
        (true, None)
    } else {
        (false, Some(BString::from(unpack_rest)))
    };

    let mut statuses = Vec::new();
    for (idx, raw) in iter.enumerate() {
        if idx >= MAX_STATUS_LINES {
            bail!(corruption("receive-pack report-status exceeded line limit"));
        }
        let line = raw.trim_end_with(|c| c == '\n' || c == '\r');
        if let Some(ref_name) = line.strip_prefix(b"ok ") {
            if ref_name.is_empty() {
                bail!(corruption("receive-pack report-status 'ok' line missing ref name"));
            }
            statuses.push(RefStatus::Ok {
                ref_name: BString::from(ref_name),
            });
        } else if let Some(rest) = line.strip_prefix(b"ng ") {
            let (ref_name, reason) = match rest.find_byte(b' ') {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &b""[..]),
            };
            if ref_name.is_empty() {
                bail!(corruption("receive-pack report-status 'ng' line missing ref name"));
            }
            statuses.push(RefStatus::Rejected {
                ref_name: BString::from(ref_name),
                reason: BString::from(reason),
            });
        } else {
            bail!(corruption(format!(
                "Unexpected line in receive-pack report-status: {:?}",
                line.as_bstr()
            )));
        }
    }
    Ok((unpack_ok, unpack_message, statuses))
}

/// Validate a push [`Command`] before formatting it on the wire.
pub fn validate_command(command: &Command) -> Result {
    if command.old.is_null() && command.new.is_null() {
        bail!(validation("Push command must specify a non-null old or new object ID"));
    }
    if command.remote_ref_name.is_empty()
        || command
            .remote_ref_name
            .iter()
            .any(|&b| b == 0 || b == b'\r' || b == b'\n' || b.is_ascii_whitespace())
    {
        bail!(validation(format!(
            "Invalid remote reference name for push: {:?}",
            command.remote_ref_name
        )));
    }
    Ok(())
}

/// Format command packet-line payloads (without the 4-byte pkt-line length prefix).
pub fn format_command_lines(commands: &[Command], capabilities: &[String]) -> Result<Vec<Vec<u8>>> {
    let mut lines = Vec::with_capacity(commands.len());
    for (idx, cmd) in commands.iter().enumerate() {
        validate_command(cmd)?;
        let mut line = Vec::new();
        line.extend_from_slice(cmd.old.to_hex().to_string().as_bytes());
        line.push(b' ');
        line.extend_from_slice(cmd.new.to_hex().to_string().as_bytes());
        line.push(b' ');
        line.extend_from_slice(cmd.remote_ref_name.as_slice());
        if idx == 0 && !capabilities.is_empty() {
            line.push(0);
            for (cap_idx, cap) in capabilities.iter().enumerate() {
                if cap_idx > 0 {
                    line.push(b' ');
                }
                line.extend_from_slice(cap.as_bytes());
            }
        }
        line.push(b'\n');
        if line.len() > MAX_PACKETLINE_DATA_LEN {
            bail!(validation("Push command line exceeds packet-line length limit"));
        }
        lines.push(line);
    }
    Ok(lines)
}

/// Send ref-update `commands` and an optional packfile over `transport` to `git-receive-pack`
/// and read the remote's `report-status` response.
///
/// `write_pack` is invoked only when at least one command updates or creates a reference
/// (non-null [`Command::new`]).
#[cfg(feature = "blocking-client")]
#[allow(clippy::too_many_arguments)]
pub fn send_pack<T, F>(
    transport: &mut T,
    handshake: &crate::Handshake,
    commands: &[Command],
    agent: Option<&str>,
    trace: bool,
    should_interrupt: &std::sync::atomic::AtomicBool,
    write_pack: F,
) -> Result<Response>
where
    T: gix_transport::client::blocking_io::Transport,
    F: FnOnce(&mut dyn std::io::Write) -> Result,
{
    use gix_transport::{
        client::{MessageKind, WriteMode},
        packetline::{
            PacketLineRef,
            blocking_io::{StreamingPeekableIter, encode},
            read::ProgressAction,
        },
    };
    use std::{
        io::{BufRead, Read, Write},
        sync::{Arc, Mutex, atomic::Ordering},
    };

    if should_interrupt.load(Ordering::Relaxed) {
        bail!(gix_error::cancelled("Push interrupted before sending pack"));
    }
    if commands.is_empty() {
        return Ok(Response {
            unpack_ok: true,
            unpack_message: None,
            ref_statuses: Vec::new(),
            remote_messages: Vec::new(),
            sideband_error: None,
        });
    }

    let caps = Capabilities::negotiate(&handshake.capabilities);
    if commands.iter().any(Command::is_delete) && !caps.delete_refs {
        bail!(unsupported("Remote does not advertise the 'delete-refs' capability"));
    }
    let wire_caps = caps.format_wire(agent);
    let command_lines = format_command_lines(commands, &wire_caps)?;
    let needs_pack = commands.iter().any(|cmd| !cmd.new.is_null());

    let request = transport
        .request(WriteMode::Binary, MessageKind::Flush, trace)
        .or_raise(|| message("Failed to open receive-pack request"))?;
    let (mut writer, mut reader) = request.into_parts();

    for line in &command_lines {
        encode::data_to_write(line, &mut *writer).or_raise(|| message("Failed to write receive-pack command line"))?;
    }
    encode::flush_to_write(&mut *writer).or_raise(|| message("Failed to flush receive-pack command lines"))?;

    if needs_pack {
        write_pack(&mut *writer)?;
    }
    writer
        .flush()
        .or_raise(|| message("Failed to flush receive-pack request body"))?;
    // The writer must be dropped before reading so stateless HTTP transports execute the POST.
    drop(writer);

    if should_interrupt.load(Ordering::Relaxed) {
        bail!(gix_error::cancelled("Push interrupted while awaiting remote response"));
    }

    if !caps.report_status {
        let _ = reader
            .fill_buf()
            .or_raise(|| message("Failed to read receive-pack response"))?;
        return Ok(Response {
            unpack_ok: true,
            unpack_message: None,
            ref_statuses: Vec::new(),
            remote_messages: Vec::new(),
            sideband_error: None,
        });
    }

    let remote_messages: Arc<Mutex<Vec<BString>>> = Arc::new(Mutex::new(Vec::new()));
    let sideband_error: Arc<Mutex<Option<BString>>> = Arc::new(Mutex::new(None));
    let mut raw_lines: Vec<BString> = Vec::new();

    if caps.use_sideband() {
        let messages_sink = Arc::clone(&remote_messages);
        let error_sink = Arc::clone(&sideband_error);
        let mut retained_bytes = 0usize;
        reader.set_progress_handler(Some(Box::new(move |is_err, text| {
            if should_interrupt.load(Ordering::Relaxed) {
                return ProgressAction::Break(());
            }
            let text = text.trim_end_with(|c| c == '\n' || c == '\r');
            if text.is_empty() {
                return ProgressAction::Continue(());
            }
            if is_err {
                if let Ok(mut slot) = error_sink.lock()
                    && slot.is_none()
                {
                    let capped = &text[..text.len().min(MAX_REMOTE_MESSAGE_BYTES)];
                    *slot = Some(BString::from(capped));
                }
            } else if retained_bytes < MAX_REMOTE_MESSAGE_BYTES {
                let remaining = MAX_REMOTE_MESSAGE_BYTES - retained_bytes;
                let capped = &text[..text.len().min(remaining)];
                retained_bytes += capped.len();
                if let Ok(mut list) = messages_sink.lock() {
                    list.push(BString::from(capped));
                }
            }
            ProgressAction::Continue(())
        })));

        let mut status_lines = StreamingPeekableIter::new(&mut reader, &[PacketLineRef::Flush], trace);
        while let Some(line) = status_lines.read_line() {
            if should_interrupt.load(Ordering::Relaxed) {
                bail!(gix_error::cancelled("Push interrupted while reading remote status"));
            }
            let line = line
                .or_raise(|| message("Failed to read receive-pack status stream"))?
                .or_raise(|| message("Failed to decode receive-pack status line"))?;
            if let Some(data) = line.as_slice() {
                if raw_lines.len() >= MAX_STATUS_LINES {
                    bail!(corruption("receive-pack report-status exceeded line limit"));
                }
                raw_lines.push(BString::from(data));
            }
        }
        if should_interrupt.load(Ordering::Relaxed) {
            bail!(gix_error::cancelled("Push interrupted while reading remote status"));
        }
        // Drain any remaining sideband progress/flush packets cleanly within a small bound.
        let mut drain_buf = [0u8; 4096];
        for _ in 0..16 {
            match reader.read(&mut drain_buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }
    } else {
        while let Some(line) = reader.readline() {
            if should_interrupt.load(Ordering::Relaxed) {
                bail!(gix_error::cancelled("Push interrupted while reading remote status"));
            }
            let line = line
                .or_raise(|| message("Failed to read receive-pack status stream"))?
                .or_raise(|| message("Failed to decode receive-pack status line"))?;
            if let Some(data) = line.as_slice() {
                if raw_lines.len() >= MAX_STATUS_LINES {
                    bail!(corruption("receive-pack report-status exceeded line limit"));
                }
                raw_lines.push(BString::from(data));
            }
        }
    }

    let remote_messages = remote_messages
        .lock()
        .map(|mut guard| std::mem::take(&mut *guard))
        .unwrap_or_default();
    let sideband_error = sideband_error.lock().ok().and_then(|mut guard| guard.take());

    if raw_lines.is_empty()
        && let Some(err_msg) = sideband_error
    {
        return Ok(Response {
            unpack_ok: false,
            unpack_message: Some(err_msg.clone()),
            ref_statuses: Vec::new(),
            remote_messages,
            sideband_error: Some(err_msg),
        });
    }

    let (unpack_ok, unpack_message, ref_statuses) = parse_report_status(raw_lines.iter().map(|line| line.as_bstr()))?;

    Ok(Response {
        unpack_ok,
        unpack_message,
        ref_statuses,
        remote_messages,
        sideband_error,
    })
}

/// Asynchronously send ref-update `commands` and an optional packfile over `transport` to
/// `git-receive-pack` and read the remote's `report-status` response without blocking.
///
/// `write_pack` is invoked only when at least one command updates or creates a reference
/// (non-null [`Command::new`]).
#[cfg(feature = "async-client")]
#[allow(clippy::too_many_arguments)]
pub async fn send_pack_async<T, F>(
    transport: &mut T,
    handshake: &crate::Handshake,
    commands: &[Command],
    agent: Option<&str>,
    trace: bool,
    should_interrupt: &std::sync::atomic::AtomicBool,
    write_pack: F,
) -> Result<Response>
where
    T: gix_transport::client::async_io::Transport,
    F: for<'w> FnOnce(
            &'w mut (dyn futures_io::AsyncWrite + Unpin + Send),
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result> + Send + 'w>>
        + Send,
{
    use futures_lite::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    use gix_transport::{
        client::{MessageKind, WriteMode},
        packetline::{
            PacketLineRef,
            async_io::{StreamingPeekableIter, encode},
            read::ProgressAction,
        },
    };
    use std::sync::{Arc, Mutex, atomic::Ordering};

    if should_interrupt.load(Ordering::Relaxed) {
        bail!(gix_error::cancelled("Push interrupted before sending pack"));
    }
    if commands.is_empty() {
        return Ok(Response {
            unpack_ok: true,
            unpack_message: None,
            ref_statuses: Vec::new(),
            remote_messages: Vec::new(),
            sideband_error: None,
        });
    }

    let caps = Capabilities::negotiate(&handshake.capabilities);
    if commands.iter().any(Command::is_delete) && !caps.delete_refs {
        bail!(unsupported("Remote does not advertise the 'delete-refs' capability"));
    }
    let wire_caps = caps.format_wire(agent);
    let command_lines = format_command_lines(commands, &wire_caps)?;
    let needs_pack = commands.iter().any(|cmd| !cmd.new.is_null());

    let request = transport
        .request(WriteMode::Binary, MessageKind::Flush, trace)
        .or_raise(|| message("Failed to open receive-pack request"))?;
    let (mut writer, mut reader) = request.into_parts();

    for line in &command_lines {
        encode::data_to_write(line, &mut *writer)
            .await
            .or_raise(|| message("Failed to write receive-pack command line"))?;
    }
    encode::flush_to_write(&mut *writer)
        .await
        .or_raise(|| message("Failed to flush receive-pack command lines"))?;

    if needs_pack {
        write_pack(&mut *writer).await?;
    }
    writer
        .flush()
        .await
        .or_raise(|| message("Failed to flush receive-pack request body"))?;
    writer
        .close()
        .await
        .or_raise(|| message("Failed to close receive-pack request body"))?;
    // Drop the writer before reading so stateless HTTP transports execute the POST.
    drop(writer);

    if should_interrupt.load(Ordering::Relaxed) {
        bail!(gix_error::cancelled("Push interrupted while awaiting remote response"));
    }

    if !caps.report_status {
        let _ = reader
            .fill_buf()
            .await
            .or_raise(|| message("Failed to read receive-pack response"))?;
        return Ok(Response {
            unpack_ok: true,
            unpack_message: None,
            ref_statuses: Vec::new(),
            remote_messages: Vec::new(),
            sideband_error: None,
        });
    }

    let remote_messages: Arc<Mutex<Vec<BString>>> = Arc::new(Mutex::new(Vec::new()));
    let sideband_error: Arc<Mutex<Option<BString>>> = Arc::new(Mutex::new(None));
    let mut raw_lines: Vec<BString> = Vec::new();

    if caps.use_sideband() {
        let messages_sink = Arc::clone(&remote_messages);
        let error_sink = Arc::clone(&sideband_error);
        let mut retained_bytes = 0usize;
        reader.set_progress_handler(Some(Box::new(move |is_err, text| {
            if should_interrupt.load(Ordering::Relaxed) {
                return ProgressAction::Break(());
            }
            let text = text.trim_end_with(|c| c == '\n' || c == '\r');
            if text.is_empty() {
                return ProgressAction::Continue(());
            }
            if is_err {
                if let Ok(mut slot) = error_sink.lock()
                    && slot.is_none()
                {
                    let capped = &text[..text.len().min(MAX_REMOTE_MESSAGE_BYTES)];
                    *slot = Some(BString::from(capped));
                }
            } else if retained_bytes < MAX_REMOTE_MESSAGE_BYTES {
                let remaining = MAX_REMOTE_MESSAGE_BYTES - retained_bytes;
                let capped = &text[..text.len().min(remaining)];
                retained_bytes += capped.len();
                if let Ok(mut list) = messages_sink.lock() {
                    list.push(BString::from(capped));
                }
            }
            ProgressAction::Continue(())
        })));

        let mut status_lines = Box::new(StreamingPeekableIter::new(&mut reader, &[PacketLineRef::Flush], trace));
        while let Some(line) = status_lines.read_line().await {
            if should_interrupt.load(Ordering::Relaxed) {
                bail!(gix_error::cancelled("Push interrupted while reading remote status"));
            }
            let line = line
                .or_raise(|| message("Failed to read receive-pack status stream"))?
                .or_raise(|| message("Failed to decode receive-pack status line"))?;
            if let Some(data) = line.as_slice() {
                if raw_lines.len() >= MAX_STATUS_LINES {
                    bail!(corruption("receive-pack report-status exceeded line limit"));
                }
                raw_lines.push(BString::from(data));
            }
        }
        if should_interrupt.load(Ordering::Relaxed) {
            bail!(gix_error::cancelled("Push interrupted while reading remote status"));
        }
        // Drain any remaining sideband progress/flush packets cleanly within a small bound.
        let mut drain_buf = vec![0u8; 4096];
        for _ in 0..16 {
            match reader.read(&mut drain_buf).await {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }
    } else {
        while let Some(line) = reader.readline().await {
            if should_interrupt.load(Ordering::Relaxed) {
                bail!(gix_error::cancelled("Push interrupted while reading remote status"));
            }
            let line = line
                .or_raise(|| message("Failed to read receive-pack status stream"))?
                .or_raise(|| message("Failed to decode receive-pack status line"))?;
            if let Some(data) = line.as_slice() {
                if raw_lines.len() >= MAX_STATUS_LINES {
                    bail!(corruption("receive-pack report-status exceeded line limit"));
                }
                raw_lines.push(BString::from(data));
            }
        }
    }

    let remote_messages = remote_messages
        .lock()
        .map(|mut guard| std::mem::take(&mut *guard))
        .unwrap_or_default();
    let sideband_error = sideband_error.lock().ok().and_then(|mut guard| guard.take());

    if raw_lines.is_empty()
        && let Some(err_msg) = sideband_error
    {
        return Ok(Response {
            unpack_ok: false,
            unpack_message: Some(err_msg.clone()),
            ref_statuses: Vec::new(),
            remote_messages,
            sideband_error: Some(err_msg),
        });
    }

    let (unpack_ok, unpack_message, ref_statuses) = parse_report_status(raw_lines.iter().map(|line| line.as_bstr()))?;

    Ok(Response {
        unpack_ok,
        unpack_message,
        ref_statuses,
        remote_messages,
        sideband_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_successful_and_rejected_report_status() {
        let lines = [
            BStr::new(b"unpack ok\n"),
            BStr::new(b"ok refs/heads/main\n"),
            BStr::new(b"ng refs/heads/other non-fast-forward\n"),
        ];
        let (unpack_ok, unpack_msg, statuses) = parse_report_status(lines).expect("valid status");
        assert!(unpack_ok);
        assert!(unpack_msg.is_none());
        assert_eq!(
            statuses,
            vec![
                RefStatus::Ok {
                    ref_name: "refs/heads/main".into(),
                },
                RefStatus::Rejected {
                    ref_name: "refs/heads/other".into(),
                    reason: "non-fast-forward".into(),
                },
            ]
        );
    }

    #[test]
    fn parses_failed_unpack_status() {
        let lines = [BStr::new(b"unpack index-pack abnormal exit\n")];
        let (unpack_ok, unpack_msg, statuses) = parse_report_status(lines).expect("valid status");
        assert!(!unpack_ok);
        assert_eq!(unpack_msg, Some(BString::from("index-pack abnormal exit")));
        assert!(statuses.is_empty());
    }

    #[test]
    fn rejects_empty_or_malformed_report_status() {
        assert!(parse_report_status(std::iter::empty()).is_err());
        assert!(parse_report_status([BStr::new(b"ok refs/heads/main\n")]).is_err());
        assert!(parse_report_status([BStr::new(b"unpack ok\n"), BStr::new(b"bogus\n")]).is_err());
    }

    #[test]
    fn formats_command_lines_with_capabilities_only_on_first_line() {
        let zero = gix_hash::ObjectId::null(gix_hash::Kind::Sha1);
        let one = gix_hash::ObjectId::from_hex(b"1111111111111111111111111111111111111111").expect("valid hex");
        let cmds = [
            Command {
                old: zero,
                new: one,
                remote_ref_name: "refs/heads/main".into(),
            },
            Command {
                old: zero,
                new: one,
                remote_ref_name: "refs/heads/dev".into(),
            },
        ];
        let caps = vec!["report-status".into(), "side-band-64k".into()];
        let lines = format_command_lines(&cmds, &caps).expect("valid lines");
        assert_eq!(
            lines[0],
            format!("{zero} {one} refs/heads/main\0report-status side-band-64k\n").into_bytes()
        );
        assert_eq!(lines[1], format!("{zero} {one} refs/heads/dev\n").into_bytes());
    }
}
