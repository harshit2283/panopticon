//! What releases one attach of TLS uprobes (proc_scanner.rs `Attached`):
//! its uprobe link ids and the file they were attached through. Depends
//! only on `aya` and std, so the scope_attach lab test includes this file
//! as it is.

use aya::Ebpf;
use aya::programs::UProbe;
use aya::programs::uprobe::UProbeLinkId;

/// Each probe's program name and link id, in attach order.
pub type LinkIds = Vec<(String, UProbeLinkId)>;

/// What the release rule asks of an attach's file (proc_scanner.rs
/// `Attached::release_unused`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileState {
    /// The file still has a name (`st_nlink` > 0).
    pub linked: bool,
    /// Its contents changed since the attach (size or mtime): the probes'
    /// offsets were read from the old contents.
    pub changed: bool,
}

impl FileState {
    pub const UNCHANGED: FileState = FileState {
        linked: true,
        changed: false,
    };
}

/// One attach of TLS uprobes ([`detach_tls_links`]).
#[derive(Debug, Default)]
pub struct TlsLinks {
    pub links: LinkIds,
    /// The file the probes were attached through, kept open (one
    /// descriptor per attach), with its size and mtime then
    /// ([`TlsLinks::state`]).
    pub file: Option<(std::fs::File, (u64, i64))>,
}

/// A file's size and mtime (ns), what an in-place rewrite changes. Not
/// its ctime: a chmod, or an overlay copy-up (which keeps size and mtime),
/// changes that without changing the code the probes are on.
pub fn contents_id(m: &std::fs::Metadata) -> (u64, i64) {
    use std::os::unix::fs::MetadataExt;
    (
        m.size(),
        m.mtime()
            .saturating_mul(1_000_000_000)
            .saturating_add(m.mtime_nsec()),
    )
}

impl TlsLinks {
    /// Keep `file` with the links, with its contents id now.
    pub fn with_file(links: LinkIds, file: std::fs::File) -> Self {
        let id = file.metadata().map(|m| contents_id(&m)).ok();
        TlsLinks {
            links,
            file: id.map(|id| (file, id)),
        }
    }

    /// The kept file's state, by fstat. Unreadable, or no file kept:
    /// [`FileState::UNCHANGED`] (never release on a guess).
    pub fn state(&self) -> FileState {
        use std::os::unix::fs::MetadataExt;
        let Some((f, id)) = &self.file else {
            return FileState::UNCHANGED;
        };
        match f.metadata() {
            Ok(m) => FileState {
                linked: m.nlink() > 0,
                changed: contents_id(&m) != *id,
            },
            Err(_) => FileState::UNCHANGED,
        }
    }
}

/// Whether `prog` is a return-side probe (a uretprobe, or a uprobe on a
/// Go function's RET instructions): it ends a call its entry probe opened.
pub fn is_return_probe(prog: &str) -> bool {
    let base = prog.strip_suffix("_dedup").unwrap_or(prog);
    base.ends_with("_ret")
}

/// The order [`detach_tls_links`] detaches in: every entry-side probe
/// first, newest first (a Go `Write` entry before its body probe), then
/// every return-side probe ([`is_return_probe`]), so no entry probe is
/// ever attached without the return probes that end its calls (an entry
/// without them opens calls nothing ends).
pub fn detach_order<T>(links: Vec<(String, T)>) -> Vec<(String, T)> {
    let (mut rets, mut entries): (Vec<_>, Vec<_>) = links
        .into_iter()
        .rev()
        .partition(|(p, _)| is_return_probe(p));
    entries.append(&mut rets);
    entries
}

/// Detach every probe of an attach ([`detach_order`]), then close its
/// file. Returns (probes detached, probes that could not be). aya takes a
/// link out of its program before detaching it, and its detach closes the
/// link's descriptors whatever the kernel answers, so a detach cannot be
/// retried and leaves nothing attached: the only failure is a link id the
/// program does not hold (already detached, or never attached), counted.
pub fn detach_tls_links(ebpf: &mut Ebpf, links: TlsLinks) -> (usize, usize) {
    let (mut detached, mut failed) = (0, 0);
    for (prog, id) in detach_order(links.links) {
        let Some(p) = ebpf
            .program_mut(&prog)
            .and_then(|p| <&mut UProbe>::try_from(p).ok())
        else {
            tracing::warn!(prog, "Cannot detach uprobe: no such program");
            failed += 1;
            continue;
        };
        match p.detach(id) {
            Ok(()) => detached += 1,
            Err(e) => {
                tracing::warn!(prog, error = %e, "Failed to detach uprobe");
                failed += 1;
            }
        }
    }
    drop(links.file);
    (detached, failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review MEDIUM 2: entries go first (newest first), then returns, so
    /// no entry probe outlives the return probes that end its calls, in
    /// either attach order the agent uses (OpenSSL reads attach the entry
    /// first; Go and restricted-scope writes the returns first).
    #[test]
    fn test_detach_order_entries_before_returns() {
        let order = |names: &[&str]| -> Vec<String> {
            detach_order(names.iter().map(|n| (n.to_string(), ())).collect())
                .into_iter()
                .map(|(n, _)| n)
                .collect()
        };
        assert_eq!(
            order(&[
                "ssl_write_ret",
                "ssl_write_entry_dedup",
                "ssl_read_entry",
                "ssl_read_ret"
            ]),
            [
                "ssl_read_entry",
                "ssl_write_entry_dedup",
                "ssl_read_ret",
                "ssl_write_ret"
            ]
        );
        assert_eq!(
            order(&[
                "go_tls_rrc_ret",
                "go_tls_decrypt_ret_dedup",
                "go_tls_rrc_entry",
                "go_tls_guard_ret",
                "go_tls_write_body",
                "go_tls_write_guarded",
            ]),
            [
                "go_tls_write_guarded",
                "go_tls_write_body",
                "go_tls_rrc_entry",
                "go_tls_guard_ret",
                "go_tls_decrypt_ret_dedup",
                "go_tls_rrc_ret",
            ]
        );
    }
}
