use std::{
    collections::{BinaryHeap, HashMap, HashSet, VecDeque},
    io::Write,
    sync::atomic::{AtomicBool, Ordering},
};

use gix_error::{ErrorExt, Result, ResultExt, allocation_limit, bail, cancelled, message, validation};
use gix_hash::ObjectId;
use gix_object::{Exists, Find, FindExt, Kind};
use gix_odb::HeaderExt;

use crate::bstr::BString;

use super::{Limits, PackSummary};

/// Maximum tree nesting depth followed while collecting objects for a push pack.
const MAX_TREE_DEPTH: usize = 64;

/// Check whether `ancestor` is reachable from `descendant` (including `ancestor == descendant`),
/// bounded by `max_commits` and `should_interrupt`.
pub(super) fn is_ancestor(
    repo: &crate::Repository,
    ancestor: ObjectId,
    descendant: ObjectId,
    max_commits: Option<usize>,
    should_interrupt: &AtomicBool,
) -> Result<bool> {
    if ancestor == descendant {
        return Ok(true);
    }
    if !repo.objects.exists(&ancestor) {
        return Ok(false);
    }
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut buf = Vec::new();
    visited.insert(descendant);
    queue.push_back(descendant);
    while let Some(id) = queue.pop_front() {
        if should_interrupt.load(Ordering::Relaxed) {
            bail!(cancelled("Push ancestry check interrupted"));
        }
        if let Some(limit) = max_commits
            && visited.len() > limit
        {
            bail!(allocation_limit("Push ancestry check exceeded object limit"));
        }
        let Ok(commit) = repo.objects.find_commit_iter(&id, &mut buf) else {
            continue;
        };
        for parent in commit.parent_ids() {
            if parent == ancestor {
                return Ok(true);
            }
            if visited.insert(parent) {
                queue.push_back(parent);
            }
        }
    }
    Ok(false)
}

struct TreeCollector {
    seen: HashSet<ObjectId>,
    ordered: Vec<ObjectId>,
    full_trees: HashSet<ObjectId>,
    diffed_trees: HashSet<(ObjectId, ObjectId)>,
}

impl TreeCollector {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            ordered: Vec::new(),
            full_trees: HashSet::new(),
            diffed_trees: HashSet::new(),
        }
    }

    fn record(&mut self, id: ObjectId) {
        if self.seen.insert(id) {
            self.ordered.push(id);
        }
    }
}

/// Collect the deduplicated list of local object IDs needed by a remote that already holds
/// `remote_tips`, to satisfy pushing `new_tips`.
pub(crate) fn collect_objects(
    repo: &crate::Repository,
    new_tips: &[ObjectId],
    remote_tips: &[ObjectId],
    limits: Limits,
    should_interrupt: &AtomicBool,
) -> Result<Vec<ObjectId>> {
    let mut collector = TreeCollector::new();
    let mut want_commits: Vec<ObjectId> = Vec::new();
    let mut have_commits: Vec<ObjectId> = Vec::new();
    let mut buf = Vec::new();

    // Peel tag tips to commits while collecting the tag objects themselves.
    for &tip in new_tips {
        if tip.is_null() {
            continue;
        }
        peel_want_tip(
            repo,
            tip,
            &mut collector,
            &mut want_commits,
            limits,
            should_interrupt,
            &mut buf,
        )?;
    }
    for &tip in remote_tips {
        if tip.is_null() || !repo.objects.exists(&tip) {
            continue;
        }
        if let Some(commit_id) = peel_to_commit_id(repo, tip, should_interrupt, &mut buf)? {
            have_commits.push(commit_id);
        }
    }

    let mut commits_to_send =
        collect_missing_commits(repo, &want_commits, &have_commits, limits.max_objects, should_interrupt)?;
    // Walk oldest-first so parent trees are collected before child diffs.
    commits_to_send.reverse();

    for commit_id in commits_to_send {
        check_interrupt_and_limit(&collector.seen, limits.max_objects, should_interrupt)?;
        collector.record(commit_id);
        let (new_tree, first_parent) = {
            let commit = repo
                .objects
                .find_commit(&commit_id, &mut buf)
                .or_raise(|| message!("Failed to read commit {commit_id} while preparing push pack"))?;
            let tree = commit.tree();
            let parent = commit.parents().next();
            (tree, parent)
        };
        let parent_tree = match first_parent {
            Some(parent_id) => repo
                .objects
                .try_find(&parent_id, &mut buf)
                .or_raise(|| message!("Failed to read parent commit {parent_id}"))?
                .and_then(|data| data.try_into_commit_iter().and_then(|mut it| it.tree_id().ok())),
            None => None,
        };
        if parent_tree == Some(new_tree) {
            continue;
        }
        match parent_tree {
            Some(old_tree) => diff_trees(repo, old_tree, new_tree, 0, &mut collector, limits, should_interrupt)?,
            None => collect_full_tree(repo, new_tree, 0, &mut collector, limits, should_interrupt)?,
        }
    }

    Ok(collector.ordered)
}

/// Encode `object_ids` into a Git packfile v2 written to `out`, returning pack statistics.
pub(crate) fn write_pack<W: Write>(
    repo: &crate::Repository,
    object_ids: &[ObjectId],
    limits: Limits,
    should_interrupt: &AtomicBool,
    out: W,
) -> Result<PackSummary> {
    let num_objects =
        u32::try_from(object_ids.len()).or_raise(|| validation("Push pack exceeds maximum v2 pack object count"))?;

    let counting = LimitedWriter {
        inner: out,
        written: 0,
        max_bytes: limits.max_pack_bytes,
    };
    let mut hash_writer = gix_hash::io::Write::new(counting, repo.object_hash());

    let header = gix_pack::data::header::encode(gix_pack::data::Version::V2, num_objects);
    hash_writer
        .write_all(&header)
        .or_raise(|| message("Failed to write pack header"))?;

    let mut obj_buf = Vec::new();
    let mut deflate_buf = [0u8; 16 * 1024];
    let mut compressor = gix_zlib::stream::deflate::Compress::new(gix_zlib::Compression::DEFAULT);
    let mut inflated_bytes = 0u64;

    for &oid in object_ids {
        if should_interrupt.load(Ordering::Relaxed) {
            bail!(cancelled("Push pack generation interrupted"));
        }
        let header = repo
            .objects
            .header(oid)
            .or_raise(|| message!("Failed to read object header for {oid}"))?;
        if let Some(max_obj) = limits.max_object_bytes
            && header.size() > max_obj
        {
            bail!(allocation_limit(format!(
                "Object {oid} ({} bytes) exceeds push object size limit",
                header.size()
            )));
        }
        let obj = repo
            .objects
            .find(&oid, &mut obj_buf)
            .or_raise(|| message!("Failed to read object {oid} for push pack"))?;
        let entry_header = match obj.kind {
            Kind::Commit => gix_pack::data::entry::Header::Commit,
            Kind::Tree => gix_pack::data::entry::Header::Tree,
            Kind::Blob => gix_pack::data::entry::Header::Blob,
            Kind::Tag => gix_pack::data::entry::Header::Tag,
        };
        let obj_len = obj.data.len() as u64;
        inflated_bytes = inflated_bytes.saturating_add(obj_len);
        entry_header
            .write_to(obj_len, &mut hash_writer)
            .or_raise(|| message!("Failed to write pack entry header for {oid}"))?;

        compress_to_write(&mut compressor, obj.data, &mut deflate_buf, &mut hash_writer)?;
    }

    let digest = hash_writer
        .hash
        .try_finalize()
        .or_raise(|| message("Failed to finalize pack checksum"))?;
    let mut counting = hash_writer.inner;
    counting
        .write_all(digest.as_slice())
        .or_raise(|| message("Failed to write pack trailer checksum"))?;
    counting.flush().or_raise(|| message("Failed to flush pack output"))?;

    Ok(PackSummary {
        num_objects: object_ids.len(),
        pack_bytes: counting.written,
        inflated_bytes,
    })
}

fn compress_to_write<W: Write>(
    compressor: &mut gix_zlib::stream::deflate::Compress,
    input: &[u8],
    scratch: &mut [u8],
    out: &mut W,
) -> Result {
    compressor.reset();
    let mut consumed = 0usize;
    loop {
        let before_in = compressor.total_in();
        let before_out = compressor.total_out();
        let status = compressor.compress(
            &input[consumed..],
            scratch,
            gix_zlib::stream::deflate::FlushCompress::Finish,
        )?;
        let delta_in = (compressor.total_in() - before_in) as usize;
        let delta_out = (compressor.total_out() - before_out) as usize;
        consumed += delta_in;
        if delta_out > 0 {
            out.write_all(&scratch[..delta_out])
                .or_raise(|| message("Failed to write compressed pack entry"))?;
        }
        match status {
            gix_zlib::Status::StreamEnd => break,
            gix_zlib::Status::Ok | gix_zlib::Status::BufError => {
                if delta_in == 0 && delta_out == 0 {
                    bail!(message("Zlib compression made no progress while encoding pack entry"));
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn peel_want_tip(
    repo: &crate::Repository,
    mut id: ObjectId,
    collector: &mut TreeCollector,
    want_commits: &mut Vec<ObjectId>,
    limits: Limits,
    should_interrupt: &AtomicBool,
    buf: &mut Vec<u8>,
) -> Result {
    for _ in 0..MAX_TREE_DEPTH {
        check_interrupt_and_limit(&collector.seen, limits.max_objects, should_interrupt)?;
        let header = repo
            .objects
            .header(id)
            .or_raise(|| message!("Failed to inspect object {id} for push"))?;
        match header.kind() {
            Kind::Commit => {
                want_commits.push(id);
                return Ok(());
            }
            Kind::Tag => {
                collector.record(id);
                let tag = repo
                    .objects
                    .find_tag(&id, buf)
                    .or_raise(|| message!("Failed to decode tag {id} for push"))?;
                id = tag.target();
            }
            Kind::Tree => {
                return collect_full_tree(repo, id, 0, collector, limits, should_interrupt);
            }
            Kind::Blob => {
                collector.record(id);
                return Ok(());
            }
        }
    }
    bail!(validation("Annotated tag nesting depth exceeded during push"))
}

fn peel_to_commit_id(
    repo: &crate::Repository,
    mut id: ObjectId,
    should_interrupt: &AtomicBool,
    buf: &mut Vec<u8>,
) -> Result<Option<ObjectId>> {
    for _ in 0..MAX_TREE_DEPTH {
        if should_interrupt.load(Ordering::Relaxed) {
            bail!(cancelled("Push object selection interrupted"));
        }
        let Ok(header) = repo.objects.header(id) else {
            return Ok(None);
        };
        match header.kind() {
            Kind::Commit => return Ok(Some(id)),
            Kind::Tag => {
                let Ok(tag) = repo.objects.find_tag(&id, buf) else {
                    return Ok(None);
                };
                id = tag.target();
            }
            Kind::Tree | Kind::Blob => return Ok(None),
        }
    }
    Ok(None)
}

/// Priority-queue commit walk returning commits reachable from `want_commits` and not
/// reachable from `have_commits`.
fn collect_missing_commits(
    repo: &crate::Repository,
    want_commits: &[ObjectId],
    have_commits: &[ObjectId],
    max_objects: Option<usize>,
    should_interrupt: &AtomicBool,
) -> Result<Vec<ObjectId>> {
    const WANT: u8 = 1;
    const HAVE: u8 = 2;

    if want_commits.is_empty() {
        return Ok(Vec::new());
    }

    let mut state: HashMap<ObjectId, u8> = HashMap::new();
    let mut in_heap: HashSet<ObjectId> = HashSet::new();
    let mut heap: BinaryHeap<(i64, ObjectId)> = BinaryHeap::new();
    let mut want_only_in_heap: usize = 0;
    let mut commits_to_send: Vec<ObjectId> = Vec::new();
    let mut buf = Vec::new();

    for &id in have_commits {
        if let Some(time) = commit_timestamp(repo, id, &mut buf)?
            && state.insert(id, HAVE).is_none()
        {
            heap.push((time, id));
            in_heap.insert(id);
        }
    }

    for &id in want_commits {
        if state.get(&id).copied().unwrap_or(0) & HAVE != 0 {
            continue;
        }
        let time = commit_timestamp(repo, id, &mut buf)?
            .ok_or_else(|| message!("Commit {id} to push could not be read from local store").raise())?;
        if state.insert(id, WANT).is_none() {
            heap.push((time, id));
            in_heap.insert(id);
            want_only_in_heap += 1;
        }
    }

    while want_only_in_heap > 0 {
        if should_interrupt.load(Ordering::Relaxed) {
            bail!(cancelled("Push commit walk interrupted"));
        }
        if let Some(limit) = max_objects
            && state.len() > limit
        {
            bail!(allocation_limit("Push commit traversal exceeded object limit"));
        }
        let Some((_, id)) = heap.pop() else {
            break;
        };
        if !in_heap.remove(&id) {
            continue;
        }
        let flags = state.get(&id).copied().unwrap_or(0);
        if flags & HAVE != 0 {
            let parents = commit_parents(repo, id, &mut buf);
            for parent in parents {
                match state.get(&parent).copied() {
                    None => {
                        if let Some(time) = commit_timestamp(repo, parent, &mut buf)? {
                            state.insert(parent, HAVE);
                            heap.push((time, parent));
                            in_heap.insert(parent);
                        }
                    }
                    Some(prev) if prev & HAVE == 0 => {
                        state.insert(parent, prev | HAVE);
                        if in_heap.contains(&parent) {
                            want_only_in_heap = want_only_in_heap.saturating_sub(1);
                        } else if let Some(time) = commit_timestamp(repo, parent, &mut buf)? {
                            heap.push((time, parent));
                            in_heap.insert(parent);
                        }
                    }
                    Some(_) => {}
                }
            }
        } else {
            want_only_in_heap = want_only_in_heap.saturating_sub(1);
            commits_to_send.push(id);
            let parents = commit_parents(repo, id, &mut buf);
            for parent in parents {
                if state.contains_key(&parent) {
                    continue;
                }
                if let Some(time) = commit_timestamp(repo, parent, &mut buf)? {
                    state.insert(parent, WANT);
                    heap.push((time, parent));
                    in_heap.insert(parent);
                    want_only_in_heap += 1;
                }
            }
        }
    }

    commits_to_send.retain(|id| state.get(id).copied().unwrap_or(0) & HAVE == 0);
    Ok(commits_to_send)
}

fn commit_timestamp(repo: &crate::Repository, id: ObjectId, buf: &mut Vec<u8>) -> Result<Option<i64>> {
    let Some(data) = repo
        .objects
        .try_find(&id, buf)
        .or_raise(|| message!("Failed to look up commit {id}"))?
    else {
        return Ok(None);
    };
    let Some(commit) = data.try_into_commit_iter() else {
        return Ok(None);
    };
    let seconds = commit.committer().ok().map_or(0, |sig| sig.seconds());
    Ok(Some(seconds))
}

fn commit_parents(repo: &crate::Repository, id: ObjectId, buf: &mut Vec<u8>) -> Vec<ObjectId> {
    let Ok(commit) = repo.objects.find_commit_iter(&id, buf) else {
        return Vec::new();
    };
    commit.parent_ids().collect()
}

fn collect_full_tree(
    repo: &crate::Repository,
    tree_id: ObjectId,
    depth: usize,
    collector: &mut TreeCollector,
    limits: Limits,
    should_interrupt: &AtomicBool,
) -> Result {
    if depth > MAX_TREE_DEPTH {
        bail!(validation("Tree nesting depth exceeded during push"));
    }
    check_interrupt_and_limit(&collector.seen, limits.max_objects, should_interrupt)?;
    if !collector.full_trees.insert(tree_id) {
        return Ok(());
    }
    collector.record(tree_id);

    let mut buf = Vec::new();
    let entries: Vec<(bool, ObjectId)> = {
        let tree = repo
            .objects
            .find_tree_iter(&tree_id, &mut buf)
            .or_raise(|| message!("Failed to read tree {tree_id} for push"))?;
        let mut out = Vec::new();
        for entry in tree {
            let entry = entry.or_raise(|| message!("Failed to decode entry in tree {tree_id}"))?;
            if entry.mode.is_commit() {
                continue;
            }
            out.push((entry.mode.is_tree(), entry.oid.to_owned()));
        }
        out
    };
    drop(buf);

    for (is_tree, oid) in entries {
        if is_tree {
            collect_full_tree(repo, oid, depth + 1, collector, limits, should_interrupt)?;
        } else {
            check_interrupt_and_limit(&collector.seen, limits.max_objects, should_interrupt)?;
            collector.record(oid);
        }
    }
    Ok(())
}

fn diff_trees(
    repo: &crate::Repository,
    old_tree_id: ObjectId,
    new_tree_id: ObjectId,
    depth: usize,
    collector: &mut TreeCollector,
    limits: Limits,
    should_interrupt: &AtomicBool,
) -> Result {
    if old_tree_id == new_tree_id {
        return Ok(());
    }
    if depth > MAX_TREE_DEPTH {
        bail!(validation("Tree nesting depth exceeded during push"));
    }
    check_interrupt_and_limit(&collector.seen, limits.max_objects, should_interrupt)?;
    if collector.full_trees.contains(&new_tree_id) || !collector.diffed_trees.insert((old_tree_id, new_tree_id)) {
        return Ok(());
    }
    collector.record(new_tree_id);

    let mut old_buf = Vec::new();
    let old_entries: HashMap<BString, (bool, ObjectId)> = {
        let mut map = HashMap::new();
        if let Some(data) = repo
            .objects
            .try_find(&old_tree_id, &mut old_buf)
            .or_raise(|| message!("Failed to read base tree {old_tree_id}"))?
            && let Some(tree) = data.try_into_tree_iter()
        {
            for entry in tree {
                let entry = entry.or_raise(|| message!("Failed to decode entry in base tree {old_tree_id}"))?;
                if entry.mode.is_commit() {
                    continue;
                }
                map.insert(entry.filename.to_owned(), (entry.mode.is_tree(), entry.oid.to_owned()));
            }
        }
        map
    };
    drop(old_buf);

    let mut new_buf = Vec::new();
    let changed: Vec<(bool, Option<ObjectId>, ObjectId)> = {
        let tree = repo
            .objects
            .find_tree_iter(&new_tree_id, &mut new_buf)
            .or_raise(|| message!("Failed to read tree {new_tree_id} for push"))?;
        let mut out = Vec::new();
        for entry in tree {
            let entry = entry.or_raise(|| message!("Failed to decode entry in tree {new_tree_id}"))?;
            if entry.mode.is_commit() {
                continue;
            }
            let is_tree = entry.mode.is_tree();
            let oid = entry.oid.to_owned();
            match old_entries.get(entry.filename) {
                Some(&(old_is_tree, old_oid)) if old_is_tree == is_tree && old_oid == oid => {}
                Some(&(true, old_oid)) if is_tree => out.push((true, Some(old_oid), oid)),
                _ => out.push((is_tree, None, oid)),
            }
        }
        out
    };
    drop(new_buf);
    drop(old_entries);

    for (is_tree, old_child, new_child) in changed {
        if is_tree {
            match old_child {
                Some(old_id) => diff_trees(repo, old_id, new_child, depth + 1, collector, limits, should_interrupt)?,
                None => collect_full_tree(repo, new_child, depth + 1, collector, limits, should_interrupt)?,
            }
        } else {
            check_interrupt_and_limit(&collector.seen, limits.max_objects, should_interrupt)?;
            collector.record(new_child);
        }
    }
    Ok(())
}

fn check_interrupt_and_limit(
    seen: &HashSet<ObjectId>,
    max_objects: Option<usize>,
    should_interrupt: &AtomicBool,
) -> Result {
    if should_interrupt.load(Ordering::Relaxed) {
        bail!(cancelled("Push object collection interrupted"));
    }
    if let Some(limit) = max_objects
        && seen.len() >= limit
    {
        bail!(allocation_limit("Push exceeded maximum object count limit"));
    }
    Ok(())
}

struct LimitedWriter<W> {
    inner: W,
    written: u64,
    max_bytes: Option<u64>,
}

impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if let Some(max) = self.max_bytes
            && next > max
        {
            return Err(std::io::Error::other(
                allocation_limit("Push pack size limit exceeded").raise(),
            ));
        }
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
