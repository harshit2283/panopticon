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
    /// The code at a probe's offset is no longer what it was at the attach
    /// ([`KeptFile`]): the probe would sit on another instruction.
    pub changed: bool,
}

impl FileState {
    pub const UNCHANGED: FileState = FileState {
        linked: true,
        changed: false,
    };
}

/// Bytes kept per probe offset: longer than an x86 instruction.
pub const PROBE_BYTES: usize = 16;

/// The file an attach's probes were placed in, kept open (one descriptor
/// per attach), with what tells a rewrite of the code they are on: the
/// file's (size, mtime, ctime) when it was examined, and the bytes at each
/// probe offset read before the attach. A change of size, mtime or ctime
/// (a rewrite, `cp -p` or `touch -r` included, which keep size and mtime
/// but not ctime; also a chmod or an overlay copy-up) makes
/// [`KeptFile::state`] read those bytes again: any difference is a
/// change; the same bytes (a chmod, a copy-up, which copies them) take the
/// new times as the baseline.
#[derive(Debug)]
pub struct KeptFile {
    pub file: std::fs::File,
    baseline: std::cell::Cell<(u64, i64, i64)>,
    probes: Vec<(u64, Vec<u8>)>,
    /// The file's times already differed from the examined baseline when
    /// its bytes were read: they may not be the examined code.
    changed_at_open: bool,
}

/// A file's (size, mtime, ctime), times in ns, as proc_scanner.rs
/// `FileKey` holds them.
pub fn times_of(m: &std::fs::Metadata) -> (u64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    let ns = |s: i64, n: i64| s.saturating_mul(1_000_000_000).saturating_add(n);
    (
        m.size(),
        ns(m.mtime(), m.mtime_nsec()),
        ns(m.ctime(), m.ctime_nsec()),
    )
}

impl KeptFile {
    /// Keep `file`, with `baseline` (size, mtime, ctime of the examined
    /// file; fstat now if None) and the bytes at each of `offsets` now
    /// (before the attach). If the file's times no longer equal the
    /// examined baseline (rewritten since it was examined), the attach is
    /// changed from the start ([`KeptFile::state`]).
    pub fn new(file: std::fs::File, baseline: Option<(u64, i64, i64)>, offsets: &[u64]) -> Self {
        let now = file.metadata().ok().map(|m| times_of(&m));
        let changed_at_open = matches!((baseline, now), (Some(b), Some(n)) if b != n);
        let baseline = baseline.or(now).unwrap_or_default();
        let probes = offsets
            .iter()
            .map(|&off| (off, read_at(&file, off)))
            .collect();
        KeptFile {
            file,
            baseline: std::cell::Cell::new(baseline),
            probes,
            changed_at_open,
        }
    }

    /// The file's state, by fstat (and a read of the probed bytes when its
    /// times moved). Unreadable status: [`FileState::UNCHANGED`] (never
    /// release on a guess); unreadable bytes after a move: changed.
    pub fn state(&self) -> FileState {
        use std::os::unix::fs::MetadataExt;
        let Ok(m) = self.file.metadata() else {
            return FileState::UNCHANGED;
        };
        let linked = m.nlink() > 0;
        if self.changed_at_open {
            return FileState {
                linked,
                changed: true,
            };
        }
        let now = times_of(&m);
        if now == self.baseline.get() {
            return FileState {
                linked,
                changed: false,
            };
        }
        let same = self
            .probes
            .iter()
            .all(|(off, bytes)| read_at(&self.file, *off) == *bytes);
        if same {
            self.baseline.set(now);
        }
        FileState {
            linked,
            changed: !same,
        }
    }
}

/// Up to [`PROBE_BYTES`] bytes of `file` at `off` (fewer at its end).
fn read_at(file: &std::fs::File, off: u64) -> Vec<u8> {
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; PROBE_BYTES];
    let mut n = 0;
    while n < buf.len() {
        match file.read_at(&mut buf[n..], off + n as u64) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    buf.truncate(n);
    buf
}

/// One attach of TLS uprobes ([`detach_tls_links`]).
#[derive(Debug, Default)]
pub struct TlsLinks {
    pub links: LinkIds,
    /// The file the probes were attached through ([`KeptFile`]).
    pub file: Option<KeptFile>,
}

impl TlsLinks {
    /// The kept file's state ([`KeptFile::state`]); no file kept:
    /// [`FileState::UNCHANGED`].
    pub fn state(&self) -> FileState {
        self.file
            .as_ref()
            .map_or(FileState::UNCHANGED, KeptFile::state)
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

    /// Re-review M1/L1/L2: a rewrite is told by the code at the probe
    /// offsets, checked whenever size, mtime or ctime moved from the
    /// examined baseline. A chmod (ctime only, same bytes; an overlay
    /// copy-up likewise copies them) is no change and becomes the new
    /// baseline; a same-size rewrite with the mtime put back (`cp -p`,
    /// `touch -r`) changes ctime, and its bytes differ: changed; a write
    /// away from every probe offset changes nothing the probes are on.
    #[test]
    fn test_kept_file_tells_a_rewrite_of_the_probed_code() {
        use std::io::Write;
        use std::os::unix::fs::{FileExt, PermissionsExt};
        let path = std::env::temp_dir().join(format!("kept-{}", std::process::id()));
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&[0x90; 256])
            .unwrap();
        let open = || {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap()
        };
        let m = std::fs::metadata(&path).unwrap();
        let kept = KeptFile::new(open(), Some(times_of(&m)), &[0, 64]);
        assert_eq!(kept.state(), FileState::UNCHANGED);
        let tick = || std::thread::sleep(std::time::Duration::from_millis(20));
        tick();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(kept.state(), FileState::UNCHANGED, "chmod: same bytes");
        tick();
        open().write_all_at(&[0xcc], 200).unwrap();
        assert!(!kept.state().changed, "away from every probe offset");
        tick();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let f = open();
        f.write_all_at(&[0xc3], 64).unwrap();
        f.set_modified(mtime).unwrap(); // touch -r / cp -p: same size and mtime
        let st = kept.state();
        assert!(
            st.changed && st.linked,
            "same size and mtime, new code: {st:?}"
        );
        // Rewritten between examination and the attach: changed at once.
        let examined = times_of(&std::fs::metadata(&path).unwrap());
        tick();
        open().write_all_at(&[0xcc], 200).unwrap();
        let late = KeptFile::new(open(), Some(examined), &[0, 64]);
        assert!(late.state().changed, "rewritten before its bytes were read");
        std::fs::remove_file(&path).unwrap();
        assert!(!kept.state().linked);
    }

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
