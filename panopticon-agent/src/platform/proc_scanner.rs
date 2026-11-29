// The parent module allows dead code off Linux; this covers Linux.
#![cfg_attr(target_os = "linux", allow(dead_code))]

//! TLS library discovery via /proc scanning and ELF symbol resolution.
//!
//! **Cross-platform**: `resolve_elf_symbols`, `go_build_admitted`,
//! `go_read_probes` work on any OS (testable on macOS with ELF fixtures).
//!
//! **Linux-only**: `scan_all_processes`, `scan_pid`, `parse_proc_maps`
//! read `/proc/*/maps` to find loaded TLS libraries.

use std::cell::Cell;
use std::collections::HashMap;
use std::ops::Range;

use anyhow::{Context, Result};
use object::read::elf::{ElfFile, FileHeader};
use object::{Object, ObjectSection, ObjectSymbol, ReadCache, ReadRef};

pub use super::go_read::{GoReadProbes, GoWriteProbes};
use super::go_read::{go_read_probes_from, go_write_probes_from, symbol_file_offset};
#[cfg(target_os = "linux")]
use tracing::{debug, info, warn};

// ── Types ────────────────────────────────────────────────────────────────

/// A discovered TLS library target ready for uprobe attachment.
#[derive(Debug, Clone)]
pub struct TlsTarget {
    pub pid: u32,
    pub library_path: String,
    pub tls_type: TlsType,
    /// Identity of the file the probe offsets were read from: the attach
    /// must hit that same file (see [`open_examined`]).
    pub file_key: Option<FileKey>,
    /// The device and inode the kernel shows for this process's mapping of
    /// the file (`/proc/<pid>/maps`), part of [`AttachKey`].
    pub mapped: Option<MappedId>,
}

/// Identity of a file's contents: device, inode, mtime (ns), size and
/// ctime (ns), so a file replaced or rewritten in place no longer matches,
/// nor does an overlay file copied up to a new upper inode: overlayfs
/// keeps the device, inode, mtime and size it shows, but reports the
/// ctime of the inode now behind the file (the new upper one, whose ctime
/// is that of the copy-up).
pub type FileKey = (u64, u64, i64, u64, i64);

/// A mapping's `(device, inode)` as `/proc/<pid>/maps` shows it, the device
/// as `major << 32 | minor`.
pub type MappedId = (u64, u64);

/// What the attached set records per attach ([`target_file_id`]).
pub type AttachKey = (FileKey, Option<MappedId>);

/// The inode a target's probes land on, mount-independent
/// ([`target_landed_key`]): the device and inode the kernel shows for a
/// mapping of the file, with the inode number, mtime, size and ctime of
/// its [`FileKey`] (all but the device, which overlayfs gives each mount).
pub type LandedKey = (MappedId, u64, i64, u64, i64);

/// Most attaches of TLS uprobes kept at once ([`Attached`]): one per
/// examined file and mount ([`target_file_id`]).
pub const MAX_TLS_ATTACHES: usize = 4096;
/// Most TLS uprobes kept at once, over every attach: each holds a perf
/// event descriptor and a kernel uprobe consumer. An attach is not started
/// past it (the one that crosses it is kept).
pub const MAX_TLS_PROBES: usize = 65_536;
/// Consecutive full scans an attach must be found unusable
/// ([`Attached::release_unused`]) before its probes are released.
pub const RELEASE_AFTER_SCANS: u32 = 2;

/// Counters of the TLS attach set ([`Attached`]), for
/// `panopticon_tls_*` metrics: numbers only.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AttachCounts {
    /// Attaches kept now, and their probes.
    pub attaches: usize,
    pub probes: usize,
    /// Attaches released ([`Attached::release_unused`]).
    pub released: u64,
    /// Attaches not started because [`MAX_TLS_ATTACHES`] or
    /// [`MAX_TLS_PROBES`] was reached (the target is tried again at the
    /// next scan).
    pub refused_full: u64,
    /// Go retry records dropped at [`MAX_GO_RETRIES`] ([`GoRetry`]).
    pub retry_evicted: u64,
    /// Probes of released attaches whose detach found no link (already
    /// gone: a detach cannot fail otherwise, tls_links.rs
    /// `detach_tls_links`).
    pub detach_failed: u64,
    /// Attaches released because the code at a probe offset changed since
    /// the attach (tls_links.rs `KeptFile`): the file was rewritten. The
    /// scan attaches the new contents afresh.
    pub changed: u64,
    /// Attaches whose mount could not be read (`/proc/self/fdinfo`): kept
    /// while their file is linked, as their filesystem cannot be followed.
    pub mount_unknown: u64,
}

/// What the release rule asks of an attach's file (tls_links.rs
/// `TlsLinks::state`): whether it still has a name, and whether its
/// contents changed since the attach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileState {
    pub linked: bool,
    pub changed: bool,
}

impl FileState {
    pub const UNCHANGED: FileState = FileState {
        linked: true,
        changed: false,
    };
}

/// What a full scan saw of every live process, for
/// [`Attached::release_unused`].
#[derive(Debug, Default)]
pub struct Scan {
    /// The TLS targets examined ([`scan_all_processes`]).
    pub targets: Vec<TlsTarget>,
    /// The device and inode of every executable file mapping of every
    /// process, as `/proc/<pid>/maps` shows them: deleted files, files the
    /// agent could not open or examine, and processes in a root it cannot
    /// use included.
    pub mapped: std::collections::HashSet<MappedId>,
    /// Every mount of some live process's mount namespace, by mount id,
    /// with its filesystem (`major:minor`): `/proc/<pid>/mountinfo` read
    /// once per mount namespace ([`mountinfo_mounts`]).
    pub mount_ids: HashMap<u64, u64>,
    /// The filesystems of those mounts.
    pub mounted: std::collections::HashSet<u64>,
    /// The mount namespaces whose mountinfo was read.
    pub namespaces: std::collections::HashSet<u64>,
}

/// One attach of TLS uprobes and what releases it.
#[derive(Debug)]
struct AttachRecord<L> {
    /// The inode it was proven to land on ([`Attach::landed`]).
    landed: Option<LandedKey>,
    /// [`Attach::mnt`].
    mnt: Option<u64>,
    /// The filesystem of that mount, once a scan's mountinfo showed it.
    fs: Option<u64>,
    probes: usize,
    links: L,
    /// Consecutive scans in which it was found unusable.
    unused: u32,
}

/// Every attach of TLS uprobes kept ([`attach_each`]), each with the links
/// that release it (`L`: the agent's uprobe link ids and file, `()` in
/// tests). Bounded ([`MAX_TLS_ATTACHES`], [`MAX_TLS_PROBES`]); an attach
/// that can no longer be used is released ([`Attached::release_unused`]).
#[derive(Debug)]
pub struct Attached<L> {
    records: HashMap<AttachKey, AttachRecord<L>>,
    /// Where the kernel cannot tell probe copies apart (no attach
    /// cookies), the inodes attaches were proven to land on, with the
    /// number of attaches on each; empty elsewhere.
    landed: HashMap<LandedKey, usize>,
    counts: AttachCounts,
}

impl<L> Default for Attached<L> {
    fn default() -> Self {
        Self {
            records: HashMap::new(),
            landed: HashMap::new(),
            counts: AttachCounts::default(),
        }
    }
}

impl<L> Attached<L> {
    /// Whether `target` needs no attach: its file was attached under the
    /// same key, or the inode its process maps carries probes already.
    pub fn covers(&self, target: &TlsTarget) -> bool {
        target_file_id(target).is_some_and(|id| self.records.contains_key(&id))
            || target_landed_key(target).is_some_and(|k| self.landed.contains_key(&k))
    }

    /// Whether an attach under `id` is kept.
    pub fn contains(&self, id: &AttachKey) -> bool {
        self.records.contains_key(id)
    }

    /// The set's counters.
    pub fn counts(&self) -> AttachCounts {
        self.counts
    }

    /// Count `n` probes of a released attach whose detach found no link.
    pub fn detach_failed(&mut self, n: usize) {
        self.counts.detach_failed += n as u64;
    }

    fn full(&self) -> bool {
        self.records.len() >= MAX_TLS_ATTACHES || self.counts.probes >= MAX_TLS_PROBES
    }

    fn insert(&mut self, id: AttachKey, done: Attach<L>) {
        let (_, ino, mtime, size, ctime) = id.0;
        let landed = done.landed.map(|m| (m, ino, mtime, size, ctime));
        if let Some(k) = landed {
            *self.landed.entry(k).or_default() += 1;
        }
        self.counts.probes += done.probes;
        if done.mnt.is_none() {
            self.counts.mount_unknown += 1;
        }
        let old = self.records.insert(
            id,
            AttachRecord {
                landed,
                mnt: done.mnt,
                fs: None,
                probes: done.probes,
                links: done.links,
                unused: 0,
            },
        );
        debug_assert!(old.is_none(), "a covered key is never attached again");
        self.counts.attaches = self.records.len();
    }

    /// After a full scan ([`Scan`]): the links of every attach found
    /// unusable in [`RELEASE_AFTER_SCANS`] scans in a row, and of every
    /// attach whose file's contents changed, for the caller to detach. Its
    /// key is forgotten with it, so a process that maps the file later
    /// attaches it again. Go retry records of files no examined process
    /// maps are dropped too.
    ///
    /// Not being mapped is no evidence: a file only short-lived processes
    /// load (a host `libssl` of cron jobs) stays attached for their next
    /// run. An attach is kept while any of these holds:
    /// 1. a target has its key, or (no attach cookies) a target's process
    ///    maps the inode it was proven to land on;
    /// 2. the file is still linked and its filesystem is mounted in some
    ///    live process's mount namespace: the mount it was opened through
    ///    ([`Attach::mnt`]) is in a live mountinfo, or the filesystem that
    ///    mount showed (resolved from the first scan whose mountinfo had
    ///    it) is mounted anywhere. A host file on disk stays attached for
    ///    the agent's life, whichever process it was attached for; a
    ///    container's while its root overlay is mounted (the container
    ///    runs). The kept file pins its mount and filesystem, so neither
    ///    the mount id nor the device number can be reused while the
    ///    attach is kept. A mount no scan's mountinfo ever showed (its
    ///    namespace ended before) is mounted nowhere;
    /// 3. some process maps the device and inode its own target mapped
    ///    (deleted mappings included: a library replaced by an update, a Go
    ///    binary replaced while its old processes drain), unless an attach
    ///    kept by 1 or 2 is an equivalent copy of it (the same mapping and
    ///    file but for its device; where maps show one image layer inode
    ///    for every container of the image, RHEL, the copies of containers
    ///    that ended go while a live container's attach serves that inode).
    ///
    /// An attach whose mount could not be read is kept while its file is
    /// linked (counted, [`AttachCounts::mount_unknown`]). Whatever holds,
    /// an attach whose probed code changed (`state`: the file was
    /// rewritten) is released at once: its probes are on other
    /// instructions now.
    pub fn release_unused(
        &mut self,
        scan: &Scan,
        retry: &mut GoRetry,
        state: impl Fn(&L) -> FileState,
    ) -> Vec<L> {
        let ids: std::collections::HashSet<AttachKey> =
            scan.targets.iter().filter_map(target_file_id).collect();
        let landed: std::collections::HashSet<LandedKey> =
            scan.targets.iter().filter_map(target_landed_key).collect();
        retry.retain(|id| ids.contains(id));
        for r in self.records.values_mut() {
            if r.fs.is_none() {
                r.fs = r.mnt.and_then(|m| scan.mount_ids.get(&m).copied());
            }
        }
        let states: HashMap<AttachKey, FileState> = self
            .records
            .iter()
            .map(|(id, r)| (*id, state(&r.links)))
            .collect();
        let mounted = |r: &AttachRecord<L>| {
            r.mnt.is_none_or(|m| {
                scan.mount_ids.contains_key(&m) || r.fs.is_some_and(|d| scan.mounted.contains(&d))
            })
        };
        let kept = |id: &AttachKey, r: &AttachRecord<L>| {
            ids.contains(id)
                || r.landed.is_some_and(|k| landed.contains(&k))
                || mounted(r) && states[id].linked
        };
        // The same mapping and file but for the device ([`LandedKey`]).
        let equivalent = |(file, m): &AttachKey| {
            let (_, ino, mtime, size, ctime) = *file;
            m.map(|m| (m, ino, mtime, size, ctime))
        };
        let served: std::collections::HashSet<LandedKey> = self
            .records
            .iter()
            .filter(|(id, r)| kept(id, r))
            .filter_map(|(id, _)| equivalent(id))
            .collect();
        let mut gone = Vec::new();
        for (id, r) in &mut self.records {
            if states[id].changed {
                self.counts.changed += 1;
                gone.push(*id);
                continue;
            }
            let mapped = id.1.into_iter().chain(r.landed.map(|k| k.0));
            let used = kept(id, r)
                || mapped.into_iter().any(|m| scan.mapped.contains(&m))
                    && equivalent(id).is_none_or(|k| !served.contains(&k));
            r.unused = if used { 0 } else { r.unused + 1 };
            if r.unused >= RELEASE_AFTER_SCANS {
                gone.push(*id);
            }
        }
        let mut links = Vec::with_capacity(gone.len());
        for id in gone {
            let Some(r) = self.records.remove(&id) else {
                continue;
            };
            if let Some(k) = r.landed
                && let Some(n) = self.landed.get_mut(&k)
            {
                *n -= 1;
                if *n == 0 {
                    self.landed.remove(&k);
                }
            }
            self.counts.probes -= r.probes;
            self.counts.released += 1;
            links.push(r.links);
        }
        self.counts.attaches = self.records.len();
        links
    }
}

/// What one attach did ([`attach_each`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Attach<L> {
    /// Probes attached (0: refused; then `links` holds nothing attached).
    pub probes: usize,
    /// The device and inode the probes were proven to land on, as the
    /// kernel shows the agent's own mapping of the attach descriptor
    /// ([`landed_inode`]). Set only where probe copies cannot be told apart
    /// (no attach cookies).
    pub landed: Option<MappedId>,
    /// The mount id the attached file was opened through
    /// ([`fd_mount_id`]), read before the attach; None if unreadable.
    pub mnt: Option<u64>,
    /// What detaches the probes ([`Attached::release_unused`]).
    pub links: L,
}

impl<L: Default> From<usize> for Attach<L> {
    fn from(probes: usize) -> Self {
        Attach {
            probes,
            landed: None,
            mnt: None,
            links: L::default(),
        }
    }
}

/// The [`LandedKey`] of the inode `target`'s process maps: its mapping's
/// device and inode with the target's [`FileKey`] but for its device.
pub fn target_landed_key(target: &TlsTarget) -> Option<LandedKey> {
    let (_, ino, mtime, size, ctime) = target.file_key?;
    Some((target.mapped?, ino, mtime, size, ctime))
}

/// The [`FileKey`] of an open file (fstat: the file itself, not a path).
#[cfg(unix)]
pub fn file_key(file: &std::fs::File) -> std::io::Result<FileKey> {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata()?;
    let ns = |s: i64, n: i64| s.saturating_mul(1_000_000_000).saturating_add(n);
    Ok((
        m.dev(),
        m.ino(),
        ns(m.mtime(), m.mtime_nsec()),
        m.size(),
        ns(m.ctime(), m.ctime_nsec()),
    ))
}

/// Open the file a target's offsets were read from, for the uprobe attach
/// (F14). `library_path` lies under `/proc/<pid>/root`, which the workload
/// controls: between the scan and the attach it can swap the file, and the
/// agent would place probes at offsets examined in one file into another
/// (possibly one shared with other workloads). The file opened now must be
/// the one examined, or the attach is refused; the caller attaches through
/// `/proc/self/fd/<n>` of the returned file, so the kernel resolves exactly
/// this inode and not the path again.
#[cfg(unix)]
pub fn open_examined(target: &TlsTarget) -> std::io::Result<std::fs::File> {
    let file = open_workload_file(&target.library_path)?;
    if target.file_key.is_none() || target.file_key != Some(file_key(&file)?) {
        return Err(std::io::Error::other(
            "the file changed since it was examined",
        ));
    }
    Ok(file)
}

/// The device and inode the kernel shows for the agent's own mapping of
/// `file` (`/proc/self/maps`), the descriptor a target's probes were just
/// attached through ([`open_examined`]), if the file still has `key`
/// afterwards; None if anything fails.
///
/// A uprobe lands on the inode behind the file at attach time; under
/// overlayfs that is a layer inode every container of an image shares. On
/// RHEL 8 and 9 the maps line of a mapping names that inode (each
/// process's line, and the agent's own of its descriptor), on the Ubuntu
/// kernels of the lab an inode of the overlay itself (lab, 2026-11-22). The
/// mapping is made after the attach and `key` checked after it: a copy-up
/// only ever moves the file to a new upper inode, and changes the ctime in
/// [`FileKey`], so an unchanged key proves the inode the attach resolved is
/// the one mapped. The page is never read (no fault on a file truncated
/// meanwhile) and is unmapped before returning.
#[cfg(target_os = "linux")]
pub fn landed_inode(file: &std::fs::File, key: FileKey) -> Option<MappedId> {
    use std::os::fd::AsRawFd;
    const LEN: usize = 4096;
    // SAFETY: a private, read-only mapping of one page of an open file,
    // never dereferenced, unmapped below.
    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            LEN,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    if addr == libc::MAP_FAILED {
        return None;
    }
    let shown = std::fs::read_to_string("/proc/self/maps")
        .ok()
        .and_then(|maps| maps.lines().find_map(|l| maps_line_at(l, addr as u64)));
    // SAFETY: the mapping made above, of LEN bytes.
    unsafe { libc::munmap(addr, LEN) };
    let unchanged = file_key(file).ok()? == key;
    shown.filter(|_| unchanged)
}

/// The device and inode of a `/proc/<pid>/maps` line whose mapping starts
/// at `start`.
fn maps_line_at(line: &str, start: u64) -> Option<MappedId> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let begin = u64::from_str_radix(parts.first()?.split('-').next()?, 16).ok()?;
    if begin != start || parts.len() < 5 {
        return None;
    }
    maps_dev_ino(parts[3], parts[4])
}

/// A maps line's `major:minor` (hex) and inode as a [`MappedId`].
fn maps_dev_ino(dev: &str, ino: &str) -> Option<MappedId> {
    let (major, minor) = dev.split_once(':')?;
    let major = u64::from_str_radix(major, 16).ok()?;
    let minor = u64::from_str_radix(minor, 16).ok()?;
    Some((major << 32 | minor, ino.parse::<u64>().ok()?))
}

/// Open a file a workload controls (a mapped path under `/proc/<pid>/root`)
/// without letting it block, reach a device's driver, or be anything but a
/// regular file. The workload can replace the path at any moment: a FIFO
/// with no writer blocks open(2) forever (hanging the startup scan, or the
/// attach while it holds the eBPF lock), and opening a device runs its
/// driver's open (a watchdog starts counting down to a host reset).
///
/// So the path is first opened `O_PATH`, which pins an inode without
/// opening it (no driver, no FIFO wait); that descriptor's type must be a
/// regular file; only then is that same inode opened for reading, through
/// `/proc/self/fd/<n>`, which cannot reach another file whatever the
/// workload renames meanwhile. A path under `/proc/<pid>/root` is resolved
/// inside that root (`openat2` `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`),
/// so the workload's absolute symlinks stay in its own filesystem. A kernel
/// without `openat2` gets no workload file opened at all: a plain lookup
/// would follow those symlinks into the host's filesystem. (Every lab
/// kernel has it, RHEL 8.10's 4.18 included.) Any other path is opened as
/// it is: only the agent's own `/proc/self/fd/<n>` of a file already
/// pinned this way.
#[cfg(target_os = "linux")]
pub fn open_workload_file(path: &str) -> std::io::Result<std::fs::File> {
    open_workload_file_hooked(path, || ())
}

/// [`open_workload_file`], calling `between` after the `O_PATH` open and
/// before the type check (tests swap the path there).
#[cfg(target_os = "linux")]
fn open_workload_file_hooked(path: &str, between: impl FnOnce()) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let pinned = open_path_in_root(path)?;
    between();
    let file = std::fs::File::from(pinned);
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// An `O_PATH` descriptor for `path`, resolved inside `/proc/<pid>/root`
/// when the path is under one (refused on a kernel without `openat2`).
#[cfg(target_os = "linux")]
pub(crate) fn open_path_in_root(path: &str) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let cstr = |s: &str| CString::new(s).map_err(|_| std::io::Error::other("NUL in path"));
    let open = |dir: i32, p: &CString, flags: i32| -> std::io::Result<OwnedFd> {
        // SAFETY: openat(2) on a NUL-terminated path; the fd is owned here.
        let fd = unsafe { libc::openat(dir, p.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    const O_PATH: i32 = libc::O_PATH | libc::O_CLOEXEC;
    let in_root = path.strip_prefix("/proc/").and_then(|r| {
        let (pid, rest) = r.split_once('/')?;
        let rest = rest.strip_prefix("root/")?;
        pid.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| (format!("/proc/{pid}/root"), rest))
    });
    if let Some((root, rest)) = in_root {
        let root = open(libc::AT_FDCWD, &cstr(&root)?, O_PATH | libc::O_DIRECTORY)?;
        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
        const RESOLVE_IN_ROOT: u64 = 0x10;
        let how = OpenHow {
            flags: O_PATH as u64,
            mode: 0,
            resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
        };
        let rest = cstr(rest)?;
        // SAFETY: openat2(2) with a valid dirfd, path and open_how.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root.as_raw_fd(),
                rest.as_ptr(),
                &how,
                size_of::<OpenHow>(),
            )
        };
        if fd >= 0 {
            return Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOSYS) {
            return Err(std::io::Error::other(
                "no openat2: a workload's path cannot be confined to its root",
            ));
        }
        return Err(e);
    }
    open(libc::AT_FDCWD, &cstr(path)?, O_PATH)
}

/// Development builds off Linux (no `O_PATH`): refused unless a regular
/// file, opened non-blocking, refused unless the descriptor is one.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn open_workload_file(path: &str) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let regular = |m: std::fs::Metadata| {
        m.is_file()
            .then_some(())
            .ok_or_else(|| std::io::Error::other("not a regular file"))
    };
    regular(std::fs::metadata(path)?)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)?;
    regular(file.metadata()?)?;
    Ok(file)
}

/// The kind of TLS library discovered, with symbol offsets for uprobe attachment.
#[derive(Debug, Clone)]
pub enum TlsType {
    OpenSsl {
        ssl_write_offset: u64,
        ssl_read_offset: u64,
        /// `SSL_write_ex` / `SSL_read_ex` (OpenSSL 1.1.1+). Applications that
        /// use them never call `SSL_write` / `SSL_read`.
        ssl_write_ex_offset: Option<u64>,
        ssl_read_ex_offset: Option<u64>,
        /// `SSL_new`: its return starts a new connection on the returned
        /// object's key (tls_probes.rs `ssl_new_ret`).
        ssl_new_offset: Option<u64>,
    },
    /// Only for a build [`go_build_admitted`] accepts.
    GoTls {
        write_offset: u64,
        /// Go TLS read probe offsets (go_read.rs), if found.
        read: Option<GoReadProbes>,
        /// `Write`'s entry and RETs (go_read.rs), if found: without them
        /// the unguarded entry probe is used.
        write_guard: Option<GoWriteProbes>,
    },
}

// ── ELF Symbol Resolution (cross-platform) ──────────────────────────────

/// Resolve symbol offsets from an ELF binary's `.dynsym` or `.symtab`.
///
/// Returns a map of `symbol_name → file_offset` for each requested symbol
/// that was found. Missing symbols are silently omitted from the result.
///
/// Reads only the ELF ranges that are needed (headers, symbol and string
/// tables) instead of loading the whole file: every executable on the node is
/// probed as a potential Go binary, and reading each one fully made the
/// agent's peak RSS track the size of the largest binary on the host.
pub fn resolve_elf_symbols(path: &str, symbols: &[&str]) -> Result<HashMap<String, u64>> {
    with_untrusted_elf(path, |data| resolve_elf_symbols_from_bytes(data, symbols))
        .with_context(|| format!("failed to open ELF: {path}"))?
}

/// Largest file examined as a TLS target. Real libssl and Go binaries are far
/// smaller; anything bigger is skipped rather than parsed.
const MAX_ELF_FILE_BYTES: u64 = 1 << 30;

/// Byte budget for all reads from one workload-controlled ELF. `ReadCache`
/// allocates and zero-fills whatever size a section header declares (symtab,
/// dynsym, symtab_shndx, `.go.buildinfo`, ...), so without a cap a sparse
/// file with a huge `sh_size` OOM-kills the agent. Every read is charged
/// before it is allocated; once the budget is spent the parse fails.
const MAX_ELF_READ_BYTES: u64 = 128 << 20;

/// Charged per string lookup on top of the string itself: about what one
/// `ReadCache` string entry costs (hash slot, key, boxed bytes), so the
/// budget bounds the entries too, empty strings included. 128 MiB of budget
/// then bounds a parse to 1M lookups; a large Go binary has a few hundred
/// thousand symbols.
const MIN_STRING_CHARGE: u64 = 128;

/// Longest string `ReadCache` scans for (and keeps) in one lookup.
const MAX_STRING_SCAN: u64 = 4096;

/// `ReadRef` over a file cache that refuses reads past a cumulative budget.
#[derive(Clone, Copy)]
struct BudgetedRead<'a> {
    cache: &'a ReadCache<std::fs::File>,
    left: &'a Cell<u64>,
}

impl BudgetedRead<'_> {
    /// Spend `n` bytes of the budget. A refusal spends all of it, so every
    /// later read is refused too and a parse stops instead of carrying on
    /// with smaller reads.
    fn charge(self, n: u64) -> std::result::Result<(), ()> {
        match self.left.get().checked_sub(n) {
            Some(left) if self.left.get() > 0 => {
                self.left.set(left);
                Ok(())
            }
            _ => {
                self.left.set(0);
                Err(())
            }
        }
    }
}

impl<'a> ReadRef<'a> for BudgetedRead<'a> {
    fn len(self) -> std::result::Result<u64, ()> {
        self.cache.len()
    }

    fn read_bytes_at(self, offset: u64, size: u64) -> std::result::Result<&'a [u8], ()> {
        self.charge(size)?; // before ReadCache allocates `size` bytes
        self.cache.read_bytes_at(offset, size)
    }

    fn read_bytes_at_until(
        self,
        range: Range<u64>,
        delimiter: u8,
    ) -> std::result::Result<&'a [u8], ()> {
        // ReadCache scans up to MAX_STRING_SCAN bytes and keeps one entry
        // per lookup, even of an empty string. Reserve the most it can keep
        // before it allocates; keep charged the string plus the entry
        // (security scan F8).
        self.charge(MAX_STRING_SCAN + MIN_STRING_CHARGE)?;
        let bytes = self.cache.read_bytes_at_until(range, delimiter)?;
        let unused = MAX_STRING_SCAN.saturating_sub(bytes.len() as u64);
        self.left.set(self.left.get() + unused);
        Ok(bytes)
    }
}

/// Open a workload-controlled ELF and run `f` over a budgeted reader. Every
/// parse of a file under `/proc/<pid>/root` must go through here.
fn with_untrusted_elf<T>(path: &str, f: impl FnOnce(BudgetedRead<'_>) -> T) -> Result<T> {
    let file = open_workload_file(path)?;
    let size = file.metadata()?.len();
    anyhow::ensure!(size <= MAX_ELF_FILE_BYTES, "ELF too large: {size} bytes");
    let cache = ReadCache::new(file);
    let left = Cell::new(MAX_ELF_READ_BYTES);
    Ok(f(BudgetedRead {
        cache: &cache,
        left: &left,
    }))
}

/// Inner implementation over any `ReadRef` (a byte slice in tests, a
/// range-reading file cache in production).
pub fn resolve_elf_symbols_from_bytes<'data, R: ReadRef<'data>>(
    data: R,
    symbols: &[&str],
) -> Result<HashMap<String, u64>> {
    let mut result = HashMap::new();

    // Try 64-bit ELF first, then 32-bit
    if let Ok(elf) = ElfFile::<object::elf::FileHeader64<object::Endianness>, R>::parse(data) {
        collect_symbols(&elf, symbols, &mut result);
    } else if let Ok(elf) = ElfFile::<object::elf::FileHeader32<object::Endianness>, R>::parse(data)
    {
        collect_symbols(&elf, symbols, &mut result);
    } else {
        anyhow::bail!("not a valid ELF file");
    }

    Ok(result)
}

/// Stops at the first name that cannot be read: a spent read budget fails
/// every later lookup, and scanning on would only repeat the failure.
fn collect_symbols<'data, Elf: FileHeader, R: ReadRef<'data>>(
    elf: &ElfFile<'data, Elf, R>,
    wanted: &[&str],
    result: &mut HashMap<String, u64>,
) {
    // A uprobe is placed at a file offset: the symbol's address mapped
    // through the executable segment that holds it ([`symbol_file_offset`]).
    // An undefined symbol, or one in no executable segment, gets no probe.
    for sym in elf.symbols() {
        let Ok(name) = sym.name() else { return };
        if wanted.contains(&name)
            && !sym.is_undefined()
            && let Some(offset) = symbol_file_offset(elf, sym.address())
        {
            result.insert(name.to_string(), offset);
        }
    }
    // Also check dynamic symbols
    for sym in elf.dynamic_symbols() {
        let Ok(name) = sym.name() else { return };
        if wanted.contains(&name)
            && !result.contains_key(name)
            && !sym.is_undefined()
            && let Some(offset) = symbol_file_offset(elf, sym.address())
        {
            result.insert(name.to_string(), offset);
        }
    }
}

/// The Go TLS read probe offsets in an ELF (go_read.rs).
pub fn go_read_probes(path: &str) -> Option<GoReadProbes> {
    with_untrusted_elf(path, |data| go_read_probes_from(data)).ok()?
}

/// `(*Conn).Write`'s entry and RET offsets in the ELF at `path`.
pub fn go_write_probes(path: &str) -> Option<GoWriteProbes> {
    with_untrusted_elf(path, |data| go_write_probes_from(data)).ok()?
}

/// Whether the Go probes can read a Go binary's functions: Ok(toolchain
/// version) only when its build is positively one whose internal calling
/// convention (ABIInternal, the register ABI) they decode, for this
/// agent's architecture; otherwise why not. Read from the build
/// information the Go toolchain records (`.go.buildinfo`), never guessed
/// from a version alone: a missing or unreadable field rejects the binary,
/// and with it every Go probe, writes included.
pub fn go_build_admitted(path: &str) -> std::result::Result<String, &'static str> {
    with_untrusted_elf(path, |data| {
        let elf = ElfFile::<object::elf::FileHeader64<object::Endianness>, _>::parse(data)
            .map_err(|_| "not a 64-bit ELF")?;
        let info = elf
            .section_by_name(".go.buildinfo")
            .ok_or("no Go build information")?
            .data()
            .map_err(|_| "unreadable Go build information")?;
        admit_go_build(info, elf.architecture(), HOST_ARCH)
    })
    .map_err(|_| "cannot open")?
}

#[cfg(target_arch = "x86_64")]
const HOST_ARCH: object::Architecture = object::Architecture::X86_64;
#[cfg(target_arch = "aarch64")]
const HOST_ARCH: object::Architecture = object::Architecture::Aarch64;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const HOST_ARCH: object::Architecture = object::Architecture::Unknown;

/// [`go_build_admitted`] over the contents of `.go.buildinfo`. Admitted:
/// the format Go 1.18+ writes (64-bit little-endian, strings inline), a
/// `go1.N` version with N >= 18, `-compiler=gc`, `GOARCH` amd64 or arm64
/// matching the ELF and the agent, and no `noregabi*` experiment, either in
/// the `GOEXPERIMENT` setting or baked into the toolchain (the version's
/// ` X:` suffix). Register ABI is the default on amd64 from Go 1.17 and on
/// arm64 from 1.18; an experiment is the only way to turn it off.
fn admit_go_build(
    info: &[u8],
    elf_arch: object::Architecture,
    host_arch: object::Architecture,
) -> std::result::Result<String, &'static str> {
    const MAGIC: &[u8] = b"\xff Go buildinf:";
    if info.len() < 32 || &info[..MAGIC.len()] != MAGIC {
        return Err("no Go build information header");
    }
    // Pointer size 8; flags: inline strings (Go 1.18+), little-endian.
    if info[14] != 8 || info[15] & 3 != 2 {
        return Err("Go build information not in the Go 1.18+ 64-bit format");
    }
    let mut rest = &info[32..];
    let version = take_go_string(&mut rest).ok_or("unreadable Go version")?;
    let mut modinfo = take_go_string(&mut rest).ok_or("unreadable Go build settings")?;
    // Framed by 16-byte sentinels, as runtime/debug strips them.
    if modinfo.len() >= 33 && modinfo[modinfo.len() - 17] == b'\n' {
        modinfo = &modinfo[16..modinfo.len() - 16];
    } else {
        return Err("no Go build settings");
    }
    let version = std::str::from_utf8(version).map_err(|_| "unreadable Go version")?;
    let modinfo = std::str::from_utf8(modinfo).map_err(|_| "unreadable Go build settings")?;
    let minor = version
        .strip_prefix("go1.")
        .and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|m| m.parse::<u32>().ok())
        .ok_or("unrecognised Go version")?;
    if minor < 18 {
        return Err("Go older than 1.18");
    }
    let setting = |key: &str| {
        modinfo.lines().find_map(|l| {
            l.strip_prefix("build\t")?
                .strip_prefix(key)?
                .strip_prefix('=')
        })
    };
    if setting("-compiler") != Some("gc") {
        return Err("not built by the gc compiler");
    }
    let arch = match setting("GOARCH") {
        Some("amd64") => object::Architecture::X86_64,
        Some("arm64") => object::Architecture::Aarch64,
        _ => return Err("GOARCH not amd64 or arm64"),
    };
    if arch != elf_arch || arch != host_arch {
        return Err("built for another architecture");
    }
    if version.contains("noregabi")
        || setting("GOEXPERIMENT").is_some_and(|e| e.contains("noregabi"))
    {
        return Err("register ABI turned off by a GOEXPERIMENT");
    }
    Ok(version.to_string())
}

/// A uvarint-length-prefixed string at the start of `data`, advancing it.
fn take_go_string<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (mut len, mut shift) = (0u64, 0);
    loop {
        let (&b, rest) = data.split_first()?;
        *data = rest;
        len |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 56 {
            return None;
        }
    }
    let len = usize::try_from(len).ok().filter(|&l| l <= data.len())?;
    let (s, rest) = data.split_at(len);
    *data = rest;
    Some(s)
}

// ── /proc Scanning (Linux-only) ─────────────────────────────────────────

/// Scan all processes for loaded TLS libraries.
///
/// Reads `/proc/*/maps`, identifies `libssl.so` and Go binaries.
#[cfg(target_os = "linux")]
pub fn scan_all_processes() -> Vec<TlsTarget> {
    scan_all_processes_checked()
        .map(|s| s.targets)
        .unwrap_or_default()
}

/// Every process's TLS targets, executable mappings and mounted filesystems
/// ([`Scan`]), or None when `/proc` could not be listed: then the scan saw
/// no process at all, and must not release any attach.
#[cfg(target_os = "linux")]
pub fn scan_all_processes_checked() -> Option<Scan> {
    let mut scan = Scan::default();

    let proc_dir = match std::fs::read_dir("/proc") {
        Ok(dir) => dir,
        Err(e) => {
            warn!(error = %e, "Failed to read /proc");
            return None;
        }
    };

    for entry in proc_dir.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if let Ok(pid) = name_str.parse::<u32>() {
            scan_pid_into(pid, &mut scan);
        }
    }

    dedup_targets(&mut scan.targets);

    debug!(count = scan.targets.len(), "TLS library scan complete");
    Some(scan)
}

/// The mount id and filesystem device (`major:minor`, as [`MappedId`]
/// encodes devices) of every mount in a mountinfo file.
pub fn mountinfo_mounts(info: &str) -> impl Iterator<Item = (u64, u64)> + '_ {
    info.lines().filter_map(|l| {
        let mut f = l.split_whitespace();
        let id = f.next()?.parse::<u64>().ok()?;
        let (major, minor) = f.nth(1)?.split_once(':')?;
        Some((
            id,
            major.parse::<u64>().ok()? << 32 | minor.parse::<u64>().ok()?,
        ))
    })
}

/// The mount id an open file was opened through (`mnt_id:` of
/// `/proc/self/fdinfo/<fd>`), or None if unreadable. Unique while the
/// mount exists, which the open file guarantees.
#[cfg(target_os = "linux")]
pub fn fd_mount_id(file: &std::fs::File) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).ok()?;
    fdinfo
        .lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))?
        .trim()
        .parse()
        .ok()
}

/// Every offset a target's probes go on, for tls_links.rs `KeptFile`.
pub fn probe_offsets(tls: &TlsType) -> Vec<u64> {
    match tls {
        TlsType::OpenSsl {
            ssl_write_offset,
            ssl_read_offset,
            ssl_write_ex_offset,
            ssl_read_ex_offset,
            ssl_new_offset,
        } => [Some(*ssl_write_offset), Some(*ssl_read_offset)]
            .into_iter()
            .chain([*ssl_write_ex_offset, *ssl_read_ex_offset, *ssl_new_offset])
            .flatten()
            .collect(),
        TlsType::GoTls {
            write_offset,
            read,
            write_guard,
        } => {
            let mut v = vec![*write_offset];
            if let Some(r) = read {
                v.push(r.read_record_entry);
                v.extend(&r.read_record_rets);
                v.extend(&r.decrypt_rets);
            }
            if let Some(w) = write_guard {
                v.extend([w.write_entry, w.write_body]);
                v.extend(&w.write_rets);
            }
            v
        }
    }
}

/// The mount namespace of process `pid` (the inode of `/proc/<pid>/ns/mnt`),
/// or None (it exited, or the agent cannot read it).
#[cfg(target_os = "linux")]
pub fn mount_namespace(pid: u32) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(format!("/proc/{pid}/ns/mnt"))
        .ok()
        .map(|m| m.ino())
}

/// The key a target is attached and recorded under: the whole
/// [`FileKey`] of the file it was examined in, with the device and inode
/// the kernel shows for the process's mapping ([`TlsTarget::mapped`]).
///
/// The [`FileKey`] is the one [`TlsTarget::file_key`] holds, taken by fstat
/// on the descriptor [`open_workload_file`] opened inside the workload's
/// root and verified again at the attach ([`open_examined`]). Never a fresh
/// lookup of `library_path`: that path is under `/proc/<pid>/root`, which
/// the workload controls, and a plain stat follows its absolute symlinks
/// against the agent's root, so a co-tenant could make its target carry
/// the identity of another file (a host libssl) and displace that file's
/// own target in dedup or in the attached set (security scan F2).
///
/// A uprobe lands on the inode behind the path at attach time (for an
/// overlay file, the upper or lower inode then behind it), and a key that
/// stays the same when that inode changes skips the new one. A chmod,
/// touch or open for writing copies a lower-layer overlay file up to a new
/// upper inode, which processes mapping it from then on run, while the
/// probes stay on the lower one; overlayfs keeps the device, inode, mtime
/// and size it shows for the file. So the key carries:
/// - the ctime ([`FileKey`]), which overlayfs reports from the inode
///   behind the file, so a copy-up changes it (lab: 7.0, 6.8, 5.15, RHEL 9
///   5.14, RHEL 8 4.18);
/// - the mapping's device and inode in `/proc/<pid>/maps`, which on RHEL 9
///   and RHEL 8 name the inode behind the overlay file (the Ubuntu kernels
///   of the lab show the overlay's own, unchanged by a copy-up);
/// - mtime and size, so a recycled device and inode number (another file
///   on a new overlay mount) does not match.
///
/// Any difference is a new key and attaches again: at worst a second copy
/// of each probe on one inode, which costs nothing where attach cookies
/// are supported (tls_probes.rs `first_copy`). Under a container's overlay
/// root each container's mount shows a shared image file under a device of
/// its own, so the file is attached once per container mount: matching an
/// overlay file to the layer inode behind it by a lookup cannot be proven
/// from user space (a privately mounted layer can show the same inode
/// number, size and mtime as another file), and a wrong match skips that
/// other file. Where attach cookies are not supported (RHEL 8's 4.18)
/// every copy emits, so there a target is also skipped when the inode its
/// process maps is one the agent's probes were proven to land on
/// ([`Attached::covers`], [`landed_inode`]).
///
/// Limits (ADR-014):
/// - a process that mapped a lower-layer file before it was copied up,
///   and that the agent had not attached by then, runs an inode no path
///   reaches any more; the attach lands on the upper inode and that
///   process is not probed;
/// - a copy-up between [`open_examined`] and the attach lands the probes
///   on the upper inode under the lower inode's key;
/// - a FUSE file in a user namespace chooses its inode, mtime, size and
///   ctime, and on a recycled anonymous device can forge an attached key
///   on kernels whose maps show the overlay's inode;
/// - every ctime change adds a copy; past 63 on one uprobe, attach
///   cookies repeat;
/// - a `(deleted)` mapping is skipped ([`maps_exec_file`]).
pub fn target_file_id(target: &TlsTarget) -> Option<AttachKey> {
    target.file_key.map(|k| (k, target.mapped))
}

/// Drop repeats of one path to one examined file, and keep every other
/// path: each is a candidate for [`attach_each`]. A path's attach can be
/// refused ([`open_examined`]: a co-tenant that shares the inode swapped a
/// directory of its own path), and another path to the same file must
/// then attach it.
fn dedup_targets(targets: &mut Vec<TlsTarget>) {
    let mut seen = std::collections::HashSet::new();
    targets.retain(|t| seen.insert((target_file_id(t), t.library_path.clone())));
}

/// Attach each examined file ([`target_file_id`]) once, trying its
/// candidate paths in order until one attaches (`attach` returns the
/// probes attached, 0 when refused). TLS uprobes are attached without a
/// PID filter, so one attach covers every process mapping the file. Each
/// PID reaches it through a different `/proc/<pid>/root/...` path:
/// attaching once per path put a second copy of every probe on the file,
/// so every TLS call was emitted twice. Each container of an image shows
/// the file under an overlay device of its own, and is attached once per
/// container mount, and again when the inode behind it changes (see
/// [`target_file_id`]); where probe copies cannot be told apart (no attach
/// cookies), a mount whose process maps an inode the probes were proven
/// to land on ([`Attach::landed`]) is not attached again. Only an attach
/// records the file in `attached`, so a refused path never hides the
/// file's other paths. A target without an identity is skipped (its
/// attach is refused anyway), and so is every new attach once the set is
/// full ([`MAX_TLS_ATTACHES`], [`MAX_TLS_PROBES`]; counted in
/// [`AttachCounts::refused_full`]). Returns (files attached, probes
/// attached).
pub fn attach_each<L>(
    targets: &[TlsTarget],
    attached: &mut Attached<L>,
    attach: impl FnMut(&TlsTarget) -> Attach<L>,
) -> (usize, usize) {
    attach_each_retrying(targets, attached, &mut GoRetry::default(), attach)
}

/// [`attach_each`] for a periodic scan: a Go binary none of whose paths
/// attached a probe in a scan is tried again only after a backoff
/// ([`GoRetry`]).
pub fn attach_each_retrying<L>(
    targets: &[TlsTarget],
    attached: &mut Attached<L>,
    retry: &mut GoRetry,
    mut attach: impl FnMut(&TlsTarget) -> Attach<L>,
) -> (usize, usize) {
    retry.scan += 1;
    let (mut files, mut probes) = (0, 0);
    let mut failed = std::collections::HashSet::new();
    for target in targets {
        let Some(id) = target_file_id(target) else {
            continue;
        };
        let go = matches!(target.tls_type, TlsType::GoTls { .. });
        if attached.covers(target) || (go && retry.waiting(id)) {
            continue;
        }
        if attached.full() {
            attached.counts.refused_full += 1;
            continue;
        }
        let done = attach(target);
        if done.probes > 0 {
            probes += done.probes;
            attached.insert(id, done);
            failed.remove(&id);
            retry.remove(&id);
            files += 1;
        } else if go {
            failed.insert(id);
        }
    }
    for id in failed {
        if retry.failed(id) {
            attached.counts.retry_evicted += 1;
        }
    }
    (files, probes)
}

/// Go binaries whose attach put no probe on them, per file
/// ([`target_file_id`]): retried after 2, 4, 8 and 16 scans, then every 32
/// scans for as long as they keep failing (a failure may be transient, so
/// the binary is never given up). The backoff keeps a binary that can never
/// be probed from warning at every scan. A record is dropped when no
/// process maps its file any more ([`Attached::release_unused`]); past
/// [`MAX_GO_RETRIES`] the record due soonest is dropped (that binary is
/// then tried at its next scan, as a new one).
#[derive(Debug, Default)]
pub struct GoRetry {
    scan: u64,
    /// Failed attempts and the scan before which the file is not tried.
    failures: std::collections::HashMap<AttachKey, (u32, u64)>,
    /// The same records ordered by that scan, for eviction in O(log n).
    due: std::collections::BTreeSet<(u64, AttachKey)>,
    /// Records evicted since the last warning, and the scan of that warning.
    evicted_unwarned: u64,
    warned_at: Option<u64>,
}

/// The longest wait between attempts, in scans (`1 << GO_RETRY_MAX_SHIFT`).
const GO_RETRY_MAX_SHIFT: u32 = 5;
/// Most Go binaries in backoff at once ([`GoRetry`]).
pub const MAX_GO_RETRIES: usize = 4096;

impl GoRetry {
    fn waiting(&self, id: AttachKey) -> bool {
        self.failures
            .get(&id)
            .is_some_and(|&(_, next)| self.scan < next)
    }

    fn remove(&mut self, id: &AttachKey) {
        if let Some((_, next)) = self.failures.remove(id) {
            self.due.remove(&(next, *id));
        }
    }

    /// Keep only the records whose key `keep` accepts.
    fn retain(&mut self, keep: impl Fn(&AttachKey) -> bool) {
        let due = &mut self.due;
        self.failures.retain(|id, (_, next)| {
            let k = keep(id);
            if !k {
                due.remove(&(*next, *id));
            }
            k
        });
    }

    /// Record a failed attempt; true when another record was dropped for
    /// room ([`MAX_GO_RETRIES`]): the one due soonest, which is then tried
    /// at its next scan, as a new binary. Evictions are warned about at
    /// most once per longest wait.
    fn failed(&mut self, id: AttachKey) -> bool {
        let scan = self.scan;
        let mut evicted = false;
        if self.failures.len() >= MAX_GO_RETRIES
            && !self.failures.contains_key(&id)
            && let Some((_, old)) = self.due.pop_first()
        {
            self.failures.remove(&old);
            evicted = true;
            self.evicted_unwarned += 1;
            if self
                .warned_at
                .is_none_or(|w| scan >= w + (1 << GO_RETRY_MAX_SHIFT))
            {
                tracing::warn!(
                    evicted = self.evicted_unwarned,
                    max = MAX_GO_RETRIES,
                    "Go binaries in TLS attach backoff forgotten: too many failing"
                );
                self.warned_at = Some(scan);
                self.evicted_unwarned = 0;
            }
        }
        let (n, next) = self.failures.entry(id).or_insert((0, 0));
        self.due.remove(&(*next, id));
        *n = n.saturating_add(1);
        let wait = 1u64 << (*n).min(GO_RETRY_MAX_SHIFT);
        if wait == 1 << GO_RETRY_MAX_SHIFT {
            tracing::warn!(
                dev = (id.0).0,
                ino = (id.0).1,
                attempts = *n,
                scans = wait,
                "Go binary attached no TLS probe; tried again after the wait"
            );
        }
        *next = scan + wait;
        self.due.insert((*next, id));
        evicted
    }
}

/// Scan a single PID's `/proc/<pid>/maps` for TLS libraries.
#[cfg(target_os = "linux")]
pub fn scan_pid(pid: u32) -> Vec<TlsTarget> {
    let mut scan = Scan::default();
    scan_pid_into(pid, &mut scan);
    scan.targets
}

/// [`scan_pid`] into `scan`, with its namespace's mounted filesystems and the
/// device and inode of every executable mapping ([`Scan`]).
#[cfg(target_os = "linux")]
fn scan_pid_into(pid: u32, scan: &mut Scan) {
    // One mountinfo per mount namespace; a namespace not readable is read
    // through its next process.
    if let Some(ns) = mount_namespace(pid)
        && !scan.namespaces.contains(&ns)
        && let Ok(info) = std::fs::read_to_string(format!("/proc/{pid}/mountinfo"))
    {
        scan.namespaces.insert(ns);
        for (id, dev) in mountinfo_mounts(&info) {
            scan.mount_ids.insert(id, dev);
            scan.mounted.insert(dev);
        }
    }
    let Ok(content) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else {
        return; // Process may have exited
    };
    scan.mapped
        .extend(content.lines().filter_map(maps_exec_mapping));
    let libs = exec_files(&content);
    let targets = &mut scan.targets;

    for (path, _base_addr, mapped) in &libs {
        if !is_openssl_library(path) && !is_go_binary(path) {
            continue;
        }
        let namespace_path = namespace_resolved_path(pid, path);
        if let Some((tls_type, file_key)) = examine_cached(path, &namespace_path) {
            targets.push(TlsTarget {
                pid,
                library_path: namespace_path,
                tls_type,
                file_key: Some(file_key),
                mapped: *mapped,
            });
        }
    }
}

/// Bound on cached verdicts; the cache is cleared when it is reached.
#[cfg(target_os = "linux")]
const MAX_CACHED_VERDICTS: usize = 8192;

/// TLS verdict for a mapped file, cached per file (its [`FileKey`]) so each
/// binary's ELF symbol tables are parsed once, not on every periodic rescan
/// of every process that maps it. Negative verdicts (not TLS) are cached
/// too: most files examined are executables without crypto/tls.
///
/// The file is opened once and parsed through `/proc/self/fd/<n>`, so every
/// read of the examination sees the same inode as the key it is cached and
/// attached under (F14), however the workload changes the path meanwhile.
#[cfg(target_os = "linux")]
fn examine_cached(path: &str, namespace_path: &str) -> Option<(TlsType, FileKey)> {
    use std::collections::HashMap;
    use std::os::fd::AsRawFd;
    use std::sync::{Mutex, OnceLock};

    static VERDICTS: OnceLock<Mutex<HashMap<FileKey, Option<TlsType>>>> = OnceLock::new();
    let file = match open_workload_file(namespace_path) {
        Ok(file) => file,
        Err(e) => {
            debug!(path, target = %namespace_path, error = %e, "TLS candidate not examined");
            return None;
        }
    };
    let key = file_key(&file).ok()?;
    let cache = VERDICTS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(verdict) = cache.lock().ok()?.get(&key) {
        return verdict.clone().map(|t| (t, key));
    }
    let verdict = examine_binary(path, &format!("/proc/self/fd/{}", file.as_raw_fd()));
    if let Ok(mut cache) = cache.lock() {
        if cache.len() >= MAX_CACHED_VERDICTS {
            cache.clear();
        }
        cache.insert(key, verdict.clone());
    }
    verdict.map(|t| (t, key))
}

/// Parse a mapped file's ELF to see whether it is a TLS library we hook.
#[cfg(target_os = "linux")]
fn examine_binary(path: &str, namespace_path: &str) -> Option<TlsType> {
    // Check for OpenSSL
    if is_openssl_library(path)
        && let Ok(syms) = resolve_elf_symbols(
            namespace_path,
            &[
                "SSL_write",
                "SSL_read",
                "SSL_write_ex",
                "SSL_read_ex",
                "SSL_new",
            ],
        )
        && let (Some(&write_off), Some(&read_off)) = (syms.get("SSL_write"), syms.get("SSL_read"))
    {
        debug!(path, target = %namespace_path, "Found OpenSSL library");
        return Some(TlsType::OpenSsl {
            ssl_write_offset: write_off,
            ssl_read_offset: read_off,
            ssl_write_ex_offset: syms.get("SSL_write_ex").copied(),
            ssl_read_ex_offset: syms.get("SSL_read_ex").copied(),
            ssl_new_offset: syms.get("SSL_new").copied(),
        });
    }

    // Check for Go binaries
    if !is_go_binary(path) {
        return None;
    }
    let version = match go_build_admitted(namespace_path) {
        Ok(version) => version,
        Err(reason) => {
            if reason != "no Go build information" {
                debug!(path, target = %namespace_path, reason, "Go binary not probed");
            }
            return None;
        }
    };
    {
        if let Ok(syms) = resolve_elf_symbols(namespace_path, &["crypto/tls.(*Conn).Write"])
            && let Some(&write_off) = syms.get("crypto/tls.(*Conn).Write")
        {
            let read = go_read_probes(namespace_path);
            let write_guard = go_write_probes(namespace_path);
            debug!(
                path,
                target = %namespace_path,
                %version,
                read = read.is_some(),
                write_guard = write_guard.is_some(),
                "Found Go TLS binary"
            );
            return Some(TlsType::GoTls {
                write_offset: write_off,
                read,
                write_guard,
            });
        }
        debug!(
            path,
            target = %namespace_path,
            %version,
            "Go binary detected but crypto/tls.(*Conn).Write was not found"
        );
    }
    None
}

/// Parse `/proc/<pid>/maps` output, extract unique mapped files.
///
/// Returns `Vec<(library_path, base_address, mapped (dev, ino))>` for
/// mapped files with execute permission (only executable mappings can
/// contain TLS symbols), one per path and mapped device and inode: one path
/// can map two inodes (a copy-up between two mappings).
#[cfg(target_os = "linux")]
fn parse_proc_maps(pid: u32) -> Result<Vec<(String, u64, Option<MappedId>)>> {
    let maps_path = format!("/proc/{pid}/maps");
    let content = std::fs::read_to_string(&maps_path)
        .with_context(|| format!("failed to read {maps_path}"))?;
    Ok(exec_files(&content))
}

/// [`parse_proc_maps`] over a maps file's contents.
fn exec_files(content: &str) -> Vec<(String, u64, Option<MappedId>)> {
    let mut libs = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for (path, base_addr, mapped) in content.lines().filter_map(maps_exec_file) {
        if seen.insert((path.clone(), mapped)) {
            libs.push((path, base_addr, mapped));
        }
    }
    libs
}

/// The device and inode of an executable file mapping in one maps line,
/// whatever its path: a deleted file (` (deleted)`), a path outside the
/// agent's reach, or none shown. None for an anonymous mapping (inode 0)
/// or a line that does not parse.
fn maps_exec_mapping(line: &str) -> Option<MappedId> {
    let parts: Vec<&str> = line.split_whitespace().take(5).collect();
    if parts.len() < 5 || !parts[1].contains('x') {
        return None;
    }
    maps_dev_ino(parts[3], parts[4]).filter(|&(_, ino)| ino != 0)
}

/// The file, start address and device and inode of an executable file
/// mapping in one `/proc/<pid>/maps` line (`address perms offset dev inode
/// pathname`), or None. A pathname may contain spaces. A mapping whose file
/// was deleted (` (deleted)`) is skipped: its path now names another file,
/// if any, which the workload chose. A device or inode that does not parse
/// gives no [`MappedId`] (the file is still a candidate).
fn maps_exec_file(line: &str) -> Option<(String, u64, Option<MappedId>)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 6 || !parts[1].contains('x') {
        return None;
    }
    let path = parts[5..].join(" ");
    if !path.starts_with('/') || path.ends_with(" (deleted)") {
        return None;
    }
    let base = parts[0].split('-').next()?;
    let mapped = maps_dev_ino(parts[3], parts[4]);
    Some((path, u64::from_str_radix(base, 16).unwrap_or(0), mapped))
}

/// A process-local mapped path through that process's root (its mount
/// namespace), so the agent reaches binaries and shared libraries of sibling
/// containers. Always this path, never the bare one: the bare path names
/// whatever the agent's own filesystem has there. A root the agent cannot
/// use fails the open later ([`open_workload_file`]) and the file is skipped.
#[cfg(target_os = "linux")]
fn namespace_resolved_path(pid: u32, path: &str) -> String {
    format!("/proc/{pid}/root{path}")
}

/// Check if a path looks like an OpenSSL shared library.
#[cfg(target_os = "linux")]
fn is_openssl_library(path: &str) -> bool {
    let filename = path.rsplit('/').next().unwrap_or(path);
    filename.starts_with("libssl.so")
}

/// Check if a path might be a Go binary (has execute mapping, no .so extension).
/// We'll verify by looking for the `.go.buildinfo` section.
#[cfg(target_os = "linux")]
fn is_go_binary(path: &str) -> bool {
    let filename = path.rsplit('/').next().unwrap_or(path);
    // Go binaries are typically statically linked, no .so extension
    !filename.contains(".so") && !filename.starts_with("lib")
}

// ── Background TLS Scanner Task ─────────────────────────────────────────

/// The TLS scanner's attach state: what is attached, with the links that
/// release it, and the Go retry backoff. Owned by the scanner (startup
/// fills it first), not kept under the shared eBPF lock: only the scanner
/// reads or changes it.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub struct TlsAttachState {
    pub attached: Attached<crate::loader::TlsLinks>,
    pub retry: GoRetry,
}

/// The last [`AttachCounts`] the scanner published, for the metrics
/// endpoint: attaches kept, probes kept, released, refused (full),
/// Go retry records evicted. Numbers only.
static TLS_ATTACH_COUNTS: [std::sync::atomic::AtomicU64; 8] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 8];

/// Publish the attach set's counters ([`tls_attach_counts`]).
pub fn publish_attach_counts(c: AttachCounts) {
    use std::sync::atomic::Ordering::Relaxed;
    let values = [
        c.attaches as u64,
        c.probes as u64,
        c.released,
        c.refused_full,
        c.retry_evicted,
        c.detach_failed,
        c.changed,
        c.mount_unknown,
    ];
    for (slot, v) in TLS_ATTACH_COUNTS.iter().zip(values) {
        slot.store(v, Relaxed);
    }
}

/// The counters last published ([`publish_attach_counts`]).
pub fn tls_attach_counts() -> AttachCounts {
    use std::sync::atomic::Ordering::Relaxed;
    let [
        attaches,
        probes,
        released,
        refused_full,
        retry_evicted,
        detach_failed,
        changed,
        mount_unknown,
    ] = TLS_ATTACH_COUNTS.each_ref().map(|c| c.load(Relaxed));
    AttachCounts {
        attaches: attaches as usize,
        probes: probes as usize,
        released,
        refused_full,
        retry_evicted,
        detach_failed,
        changed,
        mount_unknown,
    }
}

/// Long-lived background task that periodically rescans `/proc` for new TLS
/// libraries, attaches uprobes to them, and releases those that can no
/// longer be used ([`Attached::release_unused`]).
///
/// It takes no input from the capture path: a long-lived task outside the
/// disposable pipeline must not hold captured values (ADR-014, "Narrowing").
///
/// Key design choices following review feedback:
/// - **File-based attach**: one attach per file examined and inode
///   mapped ([`target_file_id`], [`attach_each`]), not per path. This
///   handles symlinks and namespaces; an overlay root is attached per
///   container mount (without attach cookies, once per inode the probes
///   landed on, [`Attached::covers`]), and again after a copy-up.
/// - **Release**: an attach whose filesystem is mounted in no live
///   namespace (its container ended) or whose file was unlinked, and that
///   no process maps, for [`RELEASE_AFTER_SCANS`] full scans, or whose
///   probed code was rewritten, is detached
///   ([`Attached::release_unused`]); the set is
///   bounded ([`MAX_TLS_ATTACHES`], [`MAX_TLS_PROBES`]).
/// - **Off the async runtime**: the scan, the attaches and the sweep run
///   on blocking threads; the shared eBPF lock is taken per attach and per
///   release, never across a batch, so a scope publication waits for one
///   target's probes at most.
/// - **Batch logging**: one summary log per scan, not per-target
/// - **Jitter**: 0–10% of interval to prevent fleet-wide CPU spikes
#[cfg(target_os = "linux")]
pub async fn tls_scanner_task(
    shared_ebpf: std::sync::Arc<std::sync::Mutex<crate::loader::EbpfState>>,
    scan_interval: std::time::Duration,
    state: TlsAttachState,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let state = std::sync::Arc::new(std::sync::Mutex::new(state));
    let mut interval = tokio::time::interval(scan_interval);
    interval.tick().await; // skip immediate first tick — initial scan already done

    loop {
        interval.tick().await;
        // Jitter: sleep 0–10% of the interval to avoid thundering herd
        let jitter_max_ms = (scan_interval.as_millis() as u64 / 10).max(1);
        let jitter_ms = {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos() as u64;
            nanos % jitter_max_ms
        };
        tokio::time::sleep(std::time::Duration::from_millis(jitter_ms)).await;

        // ── IO + ELF parsing OUTSIDE the lock, and off the async
        //    runtime: a full scan blocks for long enough to stall the
        //    packet workers sharing the runtime threads.
        let Ok(Some(scan)) = tokio::task::spawn_blocking(scan_all_processes_checked).await else {
            continue;
        };
        // The attaches too: each is perf_event_open calls that walk every
        // mapping of the inode, up to ~130 for a Go binary. A blocking task
        // cannot be aborted: `stop` (set at shutdown) ends the batch at the
        // next attach.
        let (shared, st, stop) = (shared_ebpf.clone(), state.clone(), stop.clone());
        let newly_attached = tokio::task::spawn_blocking(move || {
            let mut st = st.lock().unwrap_or_else(|e| e.into_inner());
            scan_attach(&shared, &mut st, &scan, &stop)
        })
        .await
        .unwrap_or(0);
        let shared = shared_ebpf.clone();
        let _ = tokio::task::spawn_blocking(move || sweep_go_reads(&shared)).await;
        if newly_attached > 0 {
            info!(
                new_libraries = newly_attached,
                "Background TLS scan: attached uprobes to new libraries"
            );
        }
    }
}

/// Go TLS read slots of process instances that ended (go_read.rs `Sweep`).
/// The shared state is locked only to open the map handles: the walk runs
/// after the lock is released, so scope publication never waits on it, and
/// on a blocking thread (`tls_scanner_task`), not an async worker.
#[cfg(target_os = "linux")]
fn sweep_go_reads(shared_ebpf: &std::sync::Arc<std::sync::Mutex<crate::loader::EbpfState>>) {
    let opened = {
        let state = shared_ebpf.lock().unwrap_or_else(|e| e.into_inner());
        super::go_read::Sweep::open(&state.ebpf)
    };
    match opened.and_then(|mut sweep| sweep.run()) {
        Ok((0, 0)) => {}
        Ok((slots, epochs)) => debug!(
            slots,
            epochs, "Go TLS read slots of ended processes removed"
        ),
        Err(e) => warn!(error = %format!("{e:#}"), "Go TLS read sweep failed"),
    }
}

/// One scan's attach work, on a blocking thread ([`scan_attach`]):
/// attach uprobes for the targets not covered yet, then detach the
/// attaches [`Attached::release_unused`] finds unusable. `lock` takes the
/// shared eBPF lock, once for each attach and each release, never across
/// a batch: a scope publication between two of them waits for one only.
/// Each attach reads the capture scope under its own lock hold (loader.rs
/// `restricted_kernel_scope`), as one batch under one lock did. Once `stop`
/// is set (agent shutdown) no further attach is made, and nothing is
/// released. `detach` returns the probes whose detach failed, counted
/// ([`AttachCounts::detach_failed`]) and not retried (a detach never
/// leaves a probe attached). Returns (files newly attached,
/// probes released).
#[allow(clippy::too_many_arguments)]
pub fn attach_and_release<E: ?Sized, L: Default, G: std::ops::DerefMut<Target = E>>(
    lock: impl Fn() -> G,
    attached: &mut Attached<L>,
    retry: &mut GoRetry,
    scan: &Scan,
    stop: &std::sync::atomic::AtomicBool,
    state: impl Fn(&L) -> FileState,
    mut attach: impl FnMut(&mut E, &TlsTarget) -> Attach<L>,
    mut detach: impl FnMut(&mut E, L) -> (usize, usize),
) -> (usize, usize) {
    use std::sync::atomic::Ordering::Relaxed;
    let (newly_attached, _) = attach_each_retrying(&scan.targets, attached, retry, |t| {
        if stop.load(Relaxed) {
            return 0.into();
        }
        attach(&mut *lock(), t)
    });
    if stop.load(Relaxed) {
        return (newly_attached, 0);
    }
    let released = attached.release_unused(scan, retry, state);
    let mut probes = 0;
    for links in released {
        let (done, failed) = detach(&mut *lock(), links);
        probes += done;
        if failed > 0 {
            attached.detach_failed(failed);
        }
    }
    (newly_attached, probes)
}

/// [`attach_and_release`] on the agent's eBPF object, with the counters
/// published for the metrics endpoint. Returns the files newly attached.
#[cfg(target_os = "linux")]
fn scan_attach(
    shared_ebpf: &std::sync::Arc<std::sync::Mutex<crate::loader::EbpfState>>,
    st: &mut TlsAttachState,
    scan: &Scan,
    stop: &std::sync::atomic::AtomicBool,
) -> usize {
    let before = st.attached.counts();
    let (newly_attached, probes) = attach_and_release(
        || shared_ebpf.lock().unwrap_or_else(|e| e.into_inner()),
        &mut st.attached,
        &mut st.retry,
        scan,
        stop,
        |links: &crate::loader::TlsLinks| {
            let s = links.state();
            FileState {
                linked: s.linked,
                changed: s.changed,
            }
        },
        crate::loader::attach_tls_uprobes_on_state,
        |state: &mut crate::loader::EbpfState, links| {
            crate::loader::detach_tls_links(&mut state.ebpf, links)
        },
    );
    let counts = st.attached.counts();
    if counts.released > before.released {
        info!(
            files = counts.released - before.released,
            probes,
            "TLS uprobes released: their filesystem is no longer mounted (a container \
             ended) or their file was removed, and no process maps it; or it changed"
        );
    }
    if counts.changed > before.changed {
        info!(
            files = counts.changed - before.changed,
            "TLS uprobes released: the code they were on was rewritten; the file is \
             attached again at its new offsets"
        );
    }
    if counts.refused_full > before.refused_full {
        warn!(
            attaches = counts.attaches,
            probes = counts.probes,
            max_attaches = MAX_TLS_ATTACHES,
            max_probes = MAX_TLS_PROBES,
            "TLS attach set full: new TLS libraries not probed until others are released"
        );
    }
    publish_attach_counts(counts);
    newly_attached
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── admit_go_build ───────────────────────────────────────────────

    /// `.go.buildinfo` as the Go 1.18+ toolchain writes it.
    fn buildinfo(version: &str, settings: &[&str]) -> Vec<u8> {
        let mut b = b"\xff Go buildinf:\x08\x02".to_vec();
        b.resize(32, 0);
        let mut modinfo = vec![0xaau8; 16];
        modinfo.extend(b"path\tcommand-line-arguments\n");
        for s in settings {
            modinfo.extend(format!("build\t{s}\n").bytes());
        }
        modinfo.extend([0xbb; 16]);
        for s in [version.as_bytes(), &modinfo] {
            assert!(s.len() < 1 << 14);
            b.extend([(s.len() as u8 & 0x7f) | 0x80, (s.len() >> 7) as u8]); // uvarint
            b.extend(s);
        }
        b
    }

    const X86: object::Architecture = object::Architecture::X86_64;
    const ARM: object::Architecture = object::Architecture::Aarch64;

    #[test]
    fn test_admit_go_build_register_abi_builds() {
        let amd = [
            "-compiler=gc",
            "CGO_ENABLED=0",
            "GOARCH=amd64",
            "GOOS=linux",
            "GOAMD64=v1",
        ];
        let info = buildinfo("go1.21.5", &amd);
        assert_eq!(admit_go_build(&info, X86, X86), Ok("go1.21.5".into()));
        let arm = ["-compiler=gc", "GOARCH=arm64", "GOOS=linux"];
        assert!(admit_go_build(&buildinfo("go1.18", &arm), ARM, ARM).is_ok());
        let other_exp = ["-compiler=gc", "GOARCH=arm64", "GOEXPERIMENT=loopvar"];
        assert!(admit_go_build(&buildinfo("go1.22.0", &other_exp), ARM, ARM).is_ok());
    }

    /// Codex HIGH 2: a version alone does not establish the ABI.
    #[test]
    fn test_admit_go_build_rejects_unestablished_abi() {
        let arm = |exp: &str| buildinfo("go1.18", &["-compiler=gc", "GOARCH=arm64", exp]);
        // Go 1.18 arm64 built with the register ABI turned off.
        assert!(admit_go_build(&arm("GOEXPERIMENT=noregabiargs"), ARM, ARM).is_err());
        assert!(admit_go_build(&arm("GOEXPERIMENT=fieldtrack,noregabi"), ARM, ARM).is_err());
        // ... or a toolchain built with it off.
        let baked = buildinfo("go1.19 X:noregabiargs", &["-compiler=gc", "GOARCH=arm64"]);
        assert!(admit_go_build(&baked, ARM, ARM).is_err());
        // Settings missing: nothing is established.
        assert!(admit_go_build(&buildinfo("go1.21.5", &["GOARCH=amd64"]), X86, X86).is_err());
        assert!(admit_go_build(&buildinfo("go1.21.5", &["-compiler=gc"]), X86, X86).is_err());
        assert!(admit_go_build(&buildinfo("go1.21.5", &[]), X86, X86).is_err());
        let gccgo = buildinfo("go1.21.5", &["-compiler=gccgo", "GOARCH=amd64"]);
        assert!(admit_go_build(&gccgo, X86, X86).is_err());
        // Architecture: the build's, the ELF's and the agent's must agree.
        let amd = buildinfo("go1.21.5", &["-compiler=gc", "GOARCH=amd64"]);
        assert!(admit_go_build(&amd, ARM, ARM).is_err());
        assert!(admit_go_build(&amd, X86, ARM).is_err());
        let i386 = buildinfo("go1.21.5", &["-compiler=gc", "GOARCH=386"]);
        assert!(admit_go_build(&i386, X86, X86).is_err());
        // Versions: before 1.18, or not a release.
        let gc = ["-compiler=gc", "GOARCH=amd64"];
        assert!(admit_go_build(&buildinfo("go1.17.13", &gc), X86, X86).is_err());
        assert!(admit_go_build(&buildinfo("devel go1.23-abc", &gc), X86, X86).is_err());
        // Pre-1.18 format (pointer-referenced strings), 32-bit, truncated.
        let mut old = amd.clone();
        old[15] = 0;
        assert!(admit_go_build(&old, X86, X86).is_err());
        let mut p32 = amd.clone();
        p32[14] = 4;
        assert!(admit_go_build(&p32, X86, X86).is_err());
        for n in [0, 16, 31, 33, amd.len() - 1] {
            assert!(
                admit_go_build(&amd[..n], X86, X86).is_err(),
                "truncated at {n}"
            );
        }
    }

    /// F14: the attach opens the file the offsets were read from, or
    /// nothing: not a file swapped in at the same path, nor the same file
    /// rewritten in place.
    #[cfg(unix)]
    #[test]
    fn test_attach_refuses_a_file_swapped_after_examination() {
        let dir = std::env::temp_dir().join(format!("panopticon-f14-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lib = dir.join("libssl.so.3");
        std::fs::write(&lib, b"examined").unwrap();
        let examined = file_key(&std::fs::File::open(&lib).unwrap()).unwrap();
        let target = |key| TlsTarget {
            pid: 1,
            library_path: lib.to_string_lossy().into_owned(),
            tls_type: TlsType::GoTls {
                write_offset: 0x1000,
                read: None,
                write_guard: None,
            },
            file_key: key,
            mapped: None,
        };
        assert!(open_examined(&target(Some(examined))).is_ok());
        assert!(open_examined(&target(None)).is_err(), "never examined");

        // Swapped: another file renamed over the path.
        let other = dir.join("other");
        std::fs::write(&other, b"examined").unwrap();
        std::fs::rename(&other, &lib).unwrap();
        assert!(open_examined(&target(Some(examined))).is_err());

        // Rewritten in place: same inode, other contents.
        let swapped = file_key(&std::fs::File::open(&lib).unwrap()).unwrap();
        std::fs::write(&lib, b"rewritten, longer").unwrap();
        assert!(open_examined(&target(Some(swapped))).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    fn ssl_target(pid: u32, path: &str, key: Option<FileKey>) -> TlsTarget {
        TlsTarget {
            pid,
            library_path: path.to_string(),
            tls_type: TlsType::OpenSsl {
                ssl_write_offset: 1,
                ssl_read_offset: 2,
                ssl_write_ex_offset: None,
                ssl_read_ex_offset: None,
                ssl_new_offset: None,
            },
            file_key: key,
            mapped: None,
        }
    }

    #[test]
    fn test_dedup_targets_by_file_not_path() {
        let ssl = |pid: u32, path: &str, ino| ssl_target(pid, path, Some((1, ino, 5, 6, 8)));
        let go = |pid: u32, path: &str| TlsTarget {
            pid,
            library_path: path.to_string(),
            tls_type: TlsType::GoTls {
                write_offset: 3,
                read: None,
                write_guard: None,
            },
            file_key: Some((1, 7, 5, 6, 8)),
            mapped: None,
        };
        let mut targets = vec![
            ssl(10, "/proc/10/root/usr/lib/libssl.so.3", 42),
            ssl(11, "/proc/11/root/usr/lib/libssl.so.3", 42), // same file
            ssl(12, "/proc/12/root/usr/lib/libssl.so.3", 99), // container's own copy
            go(20, "/proc/20/root/app"),
            go(21, "/proc/21/root/app"), // same binary, other process: covered
            go(21, "/proc/21/root/app"),
            // Never examined: kept per path (its attach is refused).
            ssl_target(30, "/proc/30/root/lib/libssl.so.3", None),
            ssl_target(31, "/proc/30/root/lib/libssl.so.3", None),
            ssl_target(32, "/proc/32/root/lib/libssl.so.3", None),
        ];
        dedup_targets(&mut targets);
        let kept: Vec<u32> = targets.iter().map(|t| t.pid).collect();
        assert_eq!(kept, vec![10, 11, 12, 20, 21, 30, 32], "one per path");
        let mut attached = Attached::<()>::default();
        let mut tried = Vec::new();
        let (files, _) = attach_each(&targets, &mut attached, |t| {
            tried.push(t.pid);
            1usize.into()
        });
        assert_eq!((files, tried), (3, vec![10, 12, 20]), "one per file");
    }

    /// A Go binary none of whose paths attached a probe is tried again
    /// after 2, 4, 8 and 16 scans, then every 32; another path of it
    /// still gets its try within a scan, an OpenSSL library is tried at
    /// every scan, and a later success clears the record.
    #[test]
    fn test_go_binary_that_attached_nothing_backs_off() {
        let go = |pid: u32| TlsTarget {
            pid,
            library_path: format!("/proc/{pid}/root/app"),
            tls_type: TlsType::GoTls {
                write_offset: 3,
                read: None,
                write_guard: None,
            },
            file_key: Some((1, 7, 5, 6, 8)),
            mapped: None,
        };
        let ssl = ssl_target(
            30,
            "/proc/30/root/usr/lib/libssl.so.3",
            Some((1, 42, 5, 6, 8)),
        );
        let targets = vec![go(20), go(21), ssl];
        let mut attached = Attached::<()>::default();
        let mut retry = GoRetry::default();
        let mut tried_at = vec![];
        for scan in 1..=130u64 {
            let mut tried = vec![];
            attach_each_retrying(&targets, &mut attached, &mut retry, |t| {
                tried.push(t.pid);
                0usize.into()
            });
            if tried.contains(&20) {
                assert!(tried.contains(&21), "both paths of the binary, scan {scan}");
                tried_at.push(scan);
            }
            assert!(tried.contains(&30), "the OpenSSL library, scan {scan}");
        }
        assert_eq!(tried_at, vec![1, 3, 7, 15, 31, 63, 95, 127]);

        let mut retry = GoRetry::default();
        attach_each_retrying(&targets, &mut attached, &mut retry, |_| 0usize.into());
        attach_each_retrying(&targets, &mut attached, &mut retry, |_| 0usize.into());
        attach_each_retrying(&targets, &mut attached, &mut retry, |_| 1usize.into());
        assert!(attached.contains(&((1, 7, 5, 6, 8), None)) && retry.failures.is_empty());
    }

    /// The first path to a file is refused (a co-tenant sharing the inode
    /// swapped a directory of its own path): the next path attaches it,
    /// and only that attach records it.
    #[test]
    fn test_a_refused_path_falls_back_to_the_next() {
        let file = (1, 42, 5, 6, 8);
        let key = Some(file);
        let targets = vec![
            ssl_target(10, "/proc/10/root/usr/lib/libssl.so.3", key),
            ssl_target(11, "/proc/11/root/usr/lib/libssl.so.3", key),
            ssl_target(12, "/proc/12/root/usr/lib/libssl.so.3", key),
        ];
        let mut attached = Attached::<()>::default();
        let mut tried = Vec::new();
        let refuse_first = |t: &TlsTarget| {
            tried.push(t.pid);
            (usize::from(t.pid != 10) * 7).into()
        };
        assert_eq!(attach_each(&targets, &mut attached, refuse_first), (1, 7));
        assert_eq!(tried, vec![10, 11]);
        assert!(attached.contains(&(file, None)));

        let mut none = Attached::<()>::default();
        assert_eq!(attach_each(&targets, &mut none, |_| 0usize.into()), (0, 0));
        assert!(
            none.counts().attaches == 0,
            "a refused attach records nothing"
        );
    }

    /// A container mount's libssl, as the scan sees it in process `pid`.
    fn mount_target(pid: u32, dev: u64) -> TlsTarget {
        ssl_target(
            pid,
            &format!("/proc/{pid}/root/usr/lib/libssl.so.3"),
            Some((dev, 42, 5, 6, 8)),
        )
    }

    /// A scan that saw `targets`, the filesystems `mounted` in some live
    /// mount namespace, and executable mappings `mapped` (besides the
    /// targets' own).
    fn scan_of(targets: &[TlsTarget], mounted: &[u64], mapped: &[MappedId]) -> Scan {
        Scan {
            targets: targets.to_vec(),
            mapped: targets
                .iter()
                .filter_map(|t| t.mapped)
                .chain(mapped.iter().copied())
                .collect(),
            // Each test mount id is its filesystem's device too.
            mount_ids: mounted.iter().map(|&m| (m, m)).collect(),
            mounted: mounted.iter().copied().collect(),
            namespaces: Default::default(),
        }
    }

    /// The host's root filesystem (8:1).
    const HOST_FS: u64 = 8 << 32 | 1;
    const LINKED: FileState = FileState::UNCHANGED;
    const UNLINKED: FileState = FileState {
        linked: false,
        changed: false,
    };

    /// An attach of a file opened through mount `mnt`.
    fn made_on<L>(mnt: u64, probes: usize, links: L) -> Attach<L> {
        Attach {
            probes,
            landed: None,
            mnt: Some(mnt),
            links,
        }
    }

    /// H2: 10,000 short-lived containers (a root filesystem of their own
    /// over one image's libssl each), one alive at a time. Each scan
    /// attaches the new mount; an ended container's attach is released two
    /// scans after its filesystem is mounted nowhere: the set stays at two attaches, and
    /// each release hands back that attach's links. Before, the set and
    /// the links only grew (10,000 attaches, 70,000 probes).
    #[test]
    fn test_container_churn_keeps_the_attach_set_bounded() {
        let mut attached = Attached::<Vec<u64>>::default();
        let mut retry = GoRetry::default();
        let mut released = Vec::new();
        for c in 0..10_000u64 {
            let live = [mount_target(c as u32, 100 + c)];
            attach_each_retrying(&live, &mut attached, &mut retry, |_| made_on(c, 7, vec![c]));
            let scan = scan_of(&live, &[HOST_FS, c], &[]);
            released.extend(attached.release_unused(&scan, &mut retry, |_| LINKED));
            assert!(attached.counts().attaches <= RELEASE_AFTER_SCANS as usize);
        }
        let counts = attached.counts();
        assert_eq!((counts.attaches, counts.probes), (2, 14));
        assert_eq!(counts.released, 9_998);
        released.sort();
        assert_eq!(released, (0..9_998).map(|c| vec![c]).collect::<Vec<_>>());
    }

    /// Review MEDIUM 4: a host file only short-lived processes load (the
    /// host libssl of cron jobs) stays attached between their runs, as
    /// before: its filesystem (the host's) is mounted and the file is on
    /// disk. Unlinked (a package update) and mapped by no process, it is
    /// released after two scans; a process mapping it then attaches anew.
    #[test]
    fn test_host_file_unmapped_between_runs_stays_attached() {
        let t = ssl_target(
            10,
            "/proc/10/root/usr/lib/libssl.so.3",
            Some((8, 42, 5, 6, 8)),
        );
        let mut attached = Attached::<&str>::default();
        let mut retry = GoRetry::default();
        attach_each(std::slice::from_ref(&t), &mut attached, |_| {
            made_on(HOST_FS, 5, "host")
        });
        let idle = scan_of(&[], &[HOST_FS], &[]);
        for _ in 0..50 {
            assert!(
                attached
                    .release_unused(&idle, &mut retry, |_| LINKED)
                    .is_empty()
            );
        }
        assert!(attached.contains(&target_file_id(&t).unwrap()));
        assert!(
            attached
                .release_unused(&idle, &mut retry, |_| UNLINKED)
                .is_empty()
        );
        assert_eq!(
            attached.release_unused(&idle, &mut retry, |_| UNLINKED),
            vec!["host"],
            "unlinked and unmapped for two scans"
        );
        assert_eq!(attached.counts().probes, 0);
    }

    /// Review HIGH 1, deleted mapping: a libssl replaced by an update
    /// (renamed over: the old inode is unlinked) while processes still run
    /// it. maps shows their mappings ` (deleted)`, so no target is made
    /// for them, but their device and inode keep the attach until the last
    /// of them exits.
    #[test]
    fn test_deleted_mapping_keeps_its_attach() {
        let old: MappedId = (8 << 32 | 1, 42);
        let t = TlsTarget {
            mapped: Some(old),
            ..ssl_target(
                10,
                "/proc/10/root/usr/lib/libssl.so.3",
                Some((8, 42, 5, 6, 8)),
            )
        };
        let mut attached = Attached::<&str>::default();
        let mut retry = GoRetry::default();
        attach_each(std::slice::from_ref(&t), &mut attached, |_| {
            made_on(HOST_FS, 5, "old")
        });
        // The new libssl (another inode) is examined; the old one only
        // shows in maps, deleted.
        let new = TlsTarget {
            mapped: Some((8 << 32 | 1, 77)),
            ..ssl_target(
                11,
                "/proc/11/root/usr/lib/libssl.so.3",
                Some((8, 77, 9, 6, 9)),
            )
        };
        let draining = scan_of(std::slice::from_ref(&new), &[HOST_FS], &[old]);
        for _ in 0..10 {
            assert!(
                attached
                    .release_unused(&draining, &mut retry, |_| UNLINKED)
                    .is_empty()
            );
        }
        let done = scan_of(std::slice::from_ref(&new), &[HOST_FS], &[]);
        assert!(
            attached
                .release_unused(&done, &mut retry, |_| UNLINKED)
                .is_empty()
        );
        assert_eq!(
            attached.release_unused(&done, &mut retry, |_| UNLINKED),
            vec!["old"]
        );
    }

    /// Review HIGH 1, no target: a process whose file the agent could not
    /// open or examine (open refused, a root it cannot use, a chroot) makes
    /// no target. Its container's mounted filesystem keeps the attach; and
    /// with that gone, a process elsewhere that maps the inode (shown in
    /// maps whatever its path) keeps it.
    #[test]
    fn test_process_without_a_target_keeps_its_attach() {
        let m: MappedId = (0x2f, 7_340_032);
        let t = TlsTarget {
            mapped: Some(m),
            ..mount_target(10, 48)
        };
        let mut attached = Attached::<&str>::default();
        let mut retry = GoRetry::default();
        attach_each(std::slice::from_ref(&t), &mut attached, |_| {
            made_on(77, 5, "a")
        });
        let unexamined = scan_of(&[], &[HOST_FS, 77], &[]);
        for _ in 0..10 {
            assert!(
                attached
                    .release_unused(&unexamined, &mut retry, |_| LINKED)
                    .is_empty()
            );
        }
        let chrooted = scan_of(&[], &[HOST_FS], &[m]);
        for _ in 0..10 {
            assert!(
                attached
                    .release_unused(&chrooted, &mut retry, |_| LINKED)
                    .is_empty()
            );
        }
        let gone = scan_of(&[], &[HOST_FS], &[]);
        assert!(
            attached
                .release_unused(&gone, &mut retry, |_| LINKED)
                .is_empty()
        );
        assert_eq!(
            attached.release_unused(&gone, &mut retry, |_| LINKED),
            vec!["a"]
        );
    }

    /// An attach whose mount could not be read is never released while
    /// its file is linked (counted); a scan missing a container's mount
    /// once keeps its attach.
    #[test]
    fn test_unknown_filesystem_and_one_missed_scan() {
        let mut attached = Attached::<u8>::default();
        let mut retry = GoRetry::default();
        attach_each(&[mount_target(1, 48)], &mut attached, |_| 1usize.into());
        attach_each(&[mount_target(2, 59)], &mut attached, |_| made_on(5, 1, 2));
        let without = scan_of(&[], &[HOST_FS], &[]);
        let with = scan_of(&[], &[HOST_FS, 5], &[]);
        for _ in 0..10 {
            assert!(
                attached
                    .release_unused(&without, &mut retry, |_| LINKED)
                    .is_empty()
            );
            assert!(
                attached
                    .release_unused(&with, &mut retry, |_| LINKED)
                    .is_empty()
            );
        }
        assert!(
            attached
                .release_unused(&without, &mut retry, |_| LINKED)
                .is_empty()
        );
        assert_eq!(
            attached.release_unused(&without, &mut retry, |_| LINKED),
            vec![2]
        );
        assert_eq!(attached.counts().attaches, 1, "the unknown mount's stays");
        assert_eq!(attached.counts().mount_unknown, 1);
    }

    /// Without attach cookies, an attach proven to land on an inode covers
    /// the other mounts whose processes map that inode: it stays while any
    /// of them runs, though its own container has ended.
    #[test]
    fn test_landed_attach_kept_while_a_covered_mount_runs() {
        let lower: MappedId = (0xfc << 32 | 5, 42);
        let at = |pid, dev| TlsTarget {
            mapped: Some(lower),
            ..mount_target(pid, dev)
        };
        let mut attached = Attached::<u8>::default();
        let mut retry = GoRetry::default();
        let mut tried = vec![];
        attach_each(&[at(1, 48), at(2, 59)], &mut attached, |t| {
            tried.push(t.pid);
            Attach {
                landed: t.mapped,
                ..made_on(31, 3, 1)
            }
        });
        assert_eq!(tried, vec![1], "the second mount is covered");
        for _ in 0..5 {
            let scan = scan_of(&[at(2, 59)], &[HOST_FS, 32], &[]);
            assert!(
                attached
                    .release_unused(&scan, &mut retry, |_| LINKED)
                    .is_empty()
            );
        }
        let gone = scan_of(&[], &[HOST_FS], &[]);
        assert!(
            attached
                .release_unused(&gone, &mut retry, |_| LINKED)
                .is_empty()
        );
        assert_eq!(
            attached.release_unused(&gone, &mut retry, |_| LINKED),
            vec![1]
        );
        assert!(
            !attached.covers(&at(2, 59)),
            "its landed inode forgotten too"
        );
    }

    /// A process attached before its file was copied up runs the lower
    /// inode its probes are on, while its key now names the upper file
    /// (new ctime): both attaches stay while its container runs, and while
    /// a process maps it after; once neither holds, both go.
    #[test]
    fn test_copied_up_process_keeps_its_attach() {
        let m: MappedId = (0x2f, 7_340_032); // the overlay's own inode (Ubuntu)
        let at = |ctime| TlsTarget {
            mapped: Some(m),
            ..ssl_target(1, "/proc/1/root/o", Some((0x2f, 7_340_032, 5, 6, ctime)))
        };
        let mut attached = Attached::<&str>::default();
        let mut retry = GoRetry::default();
        attach_each(&[at(100)], &mut attached, |_| made_on(9, 1, "lower"));
        attach_each(&[at(200)], &mut attached, |_| made_on(9, 1, "upper"));
        for _ in 0..5 {
            let scan = scan_of(&[at(200)], &[HOST_FS, 9], &[]);
            assert!(
                attached
                    .release_unused(&scan, &mut retry, |_| LINKED)
                    .is_empty()
            );
        }
        for _ in 0..5 {
            // Namespace gone (say, a process that left it), mapping alive:
            // neither copy is an equivalent of the other (ctime differs).
            let scan = scan_of(&[], &[HOST_FS], &[m]);
            assert!(
                attached
                    .release_unused(&scan, &mut retry, |_| LINKED)
                    .is_empty()
            );
        }
        let gone = scan_of(&[], &[HOST_FS], &[]);
        assert!(
            attached
                .release_unused(&gone, &mut retry, |_| LINKED)
                .is_empty()
        );
        let mut released = attached.release_unused(&gone, &mut retry, |_| LINKED);
        released.sort();
        assert_eq!(released, vec!["lower", "upper"]);
    }

    /// Where maps show one image layer inode for every container of the
    /// image (RHEL kernels), the attaches of containers that ended are
    /// released while another container of the image runs: its own attach
    /// is an equivalent copy on that inode. Without one kept (its own
    /// attach not made), an ended container's copy serves it and stays.
    #[test]
    fn test_ended_containers_released_while_the_image_runs() {
        let layer: MappedId = (0xfd << 32 | 2, 58_866_894);
        let at = |pid: u32, dev: u64| TlsTarget {
            mapped: Some(layer),
            ..mount_target(pid, dev)
        };
        let mut attached = Attached::<u32>::default();
        let mut retry = GoRetry::default();
        let mut released = vec![];
        for c in 0..100u32 {
            let live = [at(1000, 1), at(c, 100 + u64::from(c))];
            attach_each(&live, &mut attached, |t| {
                made_on(u64::from(t.pid), 1, t.pid)
            });
            let scan = scan_of(&live, &[HOST_FS, 1000, u64::from(c)], &[]);
            released.extend(attached.release_unused(&scan, &mut retry, |_| LINKED));
        }
        assert_eq!(attached.counts().attaches, 1 + RELEASE_AFTER_SCANS as usize);
        assert_eq!(released.len(), 98);
        let mut attached = Attached::<u32>::default();
        attach_each(&[at(98, 198)], &mut attached, |t| {
            made_on(u64::from(t.pid), 1, t.pid)
        });
        for _ in 0..5 {
            let scan = scan_of(&[at(99, 199)], &[HOST_FS, 99], &[]);
            assert!(
                attached
                    .release_unused(&scan, &mut retry, |_| LINKED)
                    .is_empty()
            );
        }
    }

    /// The set is bounded: past MAX_TLS_ATTACHES no attach is started
    /// (counted); and the probes bound likewise.
    #[test]
    fn test_attach_set_full_refuses_and_counts() {
        let targets: Vec<_> = (0..MAX_TLS_ATTACHES as u64 + 3)
            .map(|c| mount_target(c as u32, 100 + c))
            .collect();
        let mut attached = Attached::<()>::default();
        let (files, _) = attach_each(&targets, &mut attached, |_| 1usize.into());
        assert_eq!(files, MAX_TLS_ATTACHES);
        assert_eq!(attached.counts().refused_full, 3);
        let mut attached = Attached::<()>::default();
        let (files, probes) = attach_each(&targets, &mut attached, |_| (MAX_TLS_PROBES / 2).into());
        assert_eq!((files, probes), (2, MAX_TLS_PROBES));
        assert_eq!(attached.counts().refused_full, targets.len() as u64 - 2);
    }

    /// M2: the shared eBPF lock is taken once per attach and once per
    /// release, never across the batch. A real std Mutex, and a second
    /// thread (the scope publisher) asked to take it during the first
    /// attach: the batch's next lock waits until the publisher has had it,
    /// which it can only have if the first attach released it. Under one
    /// lock for the batch, the publisher would get it only after the last
    /// attach, and the wait below times out. A detach that finds no link
    /// is counted in detach_failed, not in the probes kept.
    #[test]
    fn test_attach_and_release_lock_per_attach() {
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, Mutex, mpsc};
        use std::time::Duration;
        let shared = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let (to_publisher, publisher_rx) = mpsc::channel::<()>();
        let (publisher_done, done_rx) = mpsc::channel::<()>();
        let publisher = {
            let shared = shared.clone();
            std::thread::spawn(move || {
                publisher_rx.recv().unwrap();
                shared.lock().unwrap().push("publish");
                publisher_done.send(()).unwrap();
            })
        };
        let targets = [
            mount_target(1, 48),
            mount_target(2, 59),
            mount_target(3, 70),
        ];
        let mut attached = Attached::<u32>::default();
        let mut retry = GoRetry::default();
        let locks = std::cell::Cell::new(0);
        let go = AtomicBool::new(false);
        let (files, _) = attach_and_release(
            || {
                locks.set(locks.get() + 1);
                if locks.get() == 2 {
                    done_rx
                        .recv_timeout(Duration::from_secs(10))
                        .expect("the publisher took the lock between two attaches");
                }
                shared.lock().unwrap()
            },
            &mut attached,
            &mut retry,
            &scan_of(&targets, &[HOST_FS, 7], &[]),
            &go,
            |_| LINKED,
            |log: &mut Vec<&'static str>, t| {
                if log.is_empty() {
                    to_publisher.send(()).unwrap();
                }
                log.push("attach");
                made_on(7, 2, t.pid)
            },
            |_, _| (0, 0),
        );
        publisher.join().unwrap();
        assert_eq!(files, 3);
        assert_eq!(locks.get(), 3, "one lock per attach");
        assert_eq!(
            shared.lock().unwrap()[..],
            ["attach", "publish", "attach", "attach"]
        );
        // Their container ends: one lock per release; one detach fails.
        let mut detaches = 0;
        for _ in 0..RELEASE_AFTER_SCANS {
            attach_and_release(
                || {
                    locks.set(locks.get() + 1);
                    shared.lock().unwrap()
                },
                &mut attached,
                &mut retry,
                &scan_of(&[], &[HOST_FS], &[]),
                &go,
                |_| LINKED,
                |_, _| unreachable!("nothing to attach"),
                |_, _| {
                    detaches += 1;
                    if detaches == 1 { (1, 1) } else { (2, 0) }
                },
            );
        }
        assert_eq!(locks.get(), 6);
        let counts = attached.counts();
        assert_eq!(
            (counts.attaches, counts.probes, counts.detach_failed),
            (0, 0, 1),
            "a detach that found no link left nothing attached: counted, not retried"
        );
    }

    /// Review LOW 7: once `stop` is set (shutdown), no attach is made and
    /// nothing is released.
    #[test]
    fn test_attach_and_release_stops() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop = AtomicBool::new(false);
        let mut attached = Attached::<u32>::default();
        let mut retry = GoRetry::default();
        let targets = [mount_target(1, 48), mount_target(2, 59)];
        let lock = std::sync::Mutex::new(());
        let mut n = 0;
        attach_and_release(
            || lock.lock().unwrap(),
            &mut attached,
            &mut retry,
            &scan_of(&targets, &[HOST_FS], &[]),
            &stop,
            |_| LINKED,
            |_: &mut (), t| {
                n += 1;
                stop.store(true, Ordering::Relaxed); // shutdown during the batch
                made_on(3, 1, t.pid)
            },
            |_, _| unreachable!("nothing released after stop"),
        );
        assert_eq!(n, 1, "the batch stops at the next attach");
        assert_eq!(attached.counts().attaches, 1);
    }

    /// Go retry records are bounded (the one due soonest is dropped in
    /// O(log n), and counted) and dropped once no examined process maps
    /// their file.
    #[test]
    fn test_go_retry_bounded_and_pruned() {
        let go = |c: u64| TlsTarget {
            tls_type: TlsType::GoTls {
                write_offset: 3,
                read: None,
                write_guard: None,
            },
            ..mount_target(c as u32, 100 + c)
        };
        let targets: Vec<_> = (0..MAX_GO_RETRIES as u64 + 10).map(go).collect();
        let mut attached = Attached::<()>::default();
        let mut retry = GoRetry::default();
        attach_each_retrying(&targets, &mut attached, &mut retry, |_| 0usize.into());
        assert_eq!(retry.failures.len(), MAX_GO_RETRIES);
        assert_eq!(retry.due.len(), MAX_GO_RETRIES);
        assert_eq!(attached.counts().retry_evicted, 10);
        let mut retry = GoRetry::default();
        attach_each_retrying(&targets[..20], &mut attached, &mut retry, |_| 0usize.into());
        assert_eq!(retry.failures.len(), 20);
        attached.release_unused(&scan_of(&targets[..5], &[], &[]), &mut retry, |_| LINKED);
        assert_eq!((retry.failures.len(), retry.due.len()), (5, 5));
        attached.release_unused(&scan_of(&[], &[], &[]), &mut retry, |_| LINKED);
        assert!(retry.failures.is_empty() && retry.due.is_empty());
    }

    /// The record due soonest is the one evicted, and a record retried
    /// moves in the order.
    #[test]
    fn test_go_retry_evicts_the_soonest_due() {
        let key = |c: u64| ((100 + c, 42, 5, 6, 8), None);
        let mut retry = GoRetry::default();
        retry.failed(key(0));
        retry.failed(key(0)); // n = 2: due later than the others
        retry.scan = 1;
        for c in 1..MAX_GO_RETRIES as u64 {
            retry.failed(key(c));
        }
        assert!(retry.failed(key(99_999)), "full: one evicted");
        assert!(retry.failures.contains_key(&key(0)), "the latest due stays");
        assert_eq!(retry.failures.len(), MAX_GO_RETRIES);
        assert_eq!(retry.due.len(), MAX_GO_RETRIES);
    }

    /// Re-review C: a host libssl attached for a sandboxed service (its own
    /// mount namespace, ProtectSystem bind mounts) lives on the host's
    /// filesystem, which stays mounted after the service stops: the
    /// attach is kept, as for any host file on disk.
    #[test]
    fn test_host_file_attached_for_a_sandboxed_service_stays() {
        let t = ssl_target(
            10,
            "/proc/10/root/usr/lib/libssl.so.3",
            Some((8, 42, 5, 6, 8)),
        );
        let mut attached = Attached::<&str>::default();
        let mut retry = GoRetry::default();
        const SVC_MNT: u64 = 3_301; // the service's own mount of /
        attach_each(std::slice::from_ref(&t), &mut attached, |_| {
            made_on(SVC_MNT, 5, "svc")
        });
        let mut running = scan_of(&[], &[HOST_FS], &[]);
        running.mount_ids.insert(SVC_MNT, HOST_FS);
        assert!(
            attached
                .release_unused(&running, &mut retry, |_| LINKED)
                .is_empty()
        );
        let stopped = scan_of(&[], &[HOST_FS], &[]);
        for _ in 0..20 {
            assert!(
                attached
                    .release_unused(&stopped, &mut retry, |_| LINKED)
                    .is_empty()
            );
        }
    }

    /// Re-review D: a file rewritten in place (same inode, new contents)
    /// holds probes at the old contents' offsets: released at once
    /// whatever else holds (counted), and the scan attaches the new
    /// contents (a new key: mtime and size are part of it).
    #[test]
    fn test_file_rewritten_in_place_is_released_at_once() {
        let t = ssl_target(10, "/proc/10/root/app", Some((8, 42, 5, 6, 8)));
        let mut attached = Attached::<&str>::default();
        let mut retry = GoRetry::default();
        attach_each(std::slice::from_ref(&t), &mut attached, |_| {
            made_on(HOST_FS, 5, "old")
        });
        let live = scan_of(std::slice::from_ref(&t), &[HOST_FS], &[]);
        assert!(
            attached
                .release_unused(&live, &mut retry, |_| LINKED)
                .is_empty()
        );
        let rewritten = FileState {
            linked: true,
            changed: true,
        };
        assert_eq!(
            attached.release_unused(&live, &mut retry, |_| rewritten),
            vec!["old"],
            "released in the scan that sees the change, though its key is live"
        );
        assert_eq!(attached.counts().changed, 1);
        let new = ssl_target(10, "/proc/10/root/app", Some((8, 42, 9, 7, 9)));
        let (files, _) = attach_each(std::slice::from_ref(&new), &mut attached, |_| {
            made_on(HOST_FS, 5, "new")
        });
        assert_eq!(files, 1, "attached at the new contents' offsets");
    }

    /// mountinfo's mount id and `major:minor` per line.
    #[test]
    fn test_mountinfo_mounts() {
        let info = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
                    611 22 0:52 / /var/lib/docker/overlay2/x/merged rw - overlay overlay rw\n\
                    garbage\n";
        assert_eq!(
            mountinfo_mounts(info).collect::<Vec<_>>(),
            vec![(22, 8 << 32 | 1), (611, 52)]
        );
    }

    /// Re-review H1: the process an attach was made for is gone before the
    /// attach (a container's one-shot TLS client). Its mount was read from
    /// the kept file before the attach; the scan that found the target had
    /// its namespace's mountinfo, which resolves the mount's filesystem;
    /// once the container ends, mount and filesystem are mounted nowhere
    /// and the attach is released. A mount no scan ever showed (the whole
    /// namespace ended before) is mounted nowhere from the start.
    #[test]
    fn test_attach_for_a_gone_process_is_released_with_its_container() {
        const CTR_MNT: u64 = 1_204;
        let mut attached = Attached::<&str>::default();
        let mut retry = GoRetry::default();
        attach_each(&[mount_target(10, 48)], &mut attached, |_| {
            made_on(CTR_MNT, 5, "seen")
        });
        attach_each(&[mount_target(11, 59)], &mut attached, |_| {
            made_on(1_205, 5, "never seen")
        });
        let mut running = scan_of(&[], &[HOST_FS], &[]);
        running.mount_ids.insert(CTR_MNT, 52);
        running.mounted.insert(52);
        assert!(
            attached
                .release_unused(&running, &mut retry, |_| LINKED)
                .is_empty()
        );
        assert_eq!(
            attached.release_unused(&running, &mut retry, |_| LINKED),
            vec!["never seen"]
        );
        let ended = scan_of(&[], &[HOST_FS], &[]);
        assert!(
            attached
                .release_unused(&ended, &mut retry, |_| LINKED)
                .is_empty()
        );
        assert_eq!(
            attached.release_unused(&ended, &mut retry, |_| LINKED),
            vec!["seen"]
        );
        assert_eq!(attached.counts().attaches, 0);
    }

    /// Every executable file mapping's device and inode, deleted ones and
    /// paths the agent cannot reach included; not anonymous or
    /// non-executable ones.
    #[test]
    fn test_maps_exec_mapping() {
        let m = maps_exec_mapping;
        assert_eq!(
            m("7f00-7f10 r-xp 00000000 08:01 42 /usr/lib/libssl.so.3 (deleted)"),
            Some((8 << 32 | 1, 42))
        );
        assert_eq!(
            m("7f00-7f10 r-xp 00000000 00:2f 7340032 /app"),
            Some((0x2f, 7_340_032))
        );
        assert_eq!(m("7f00-7f10 r-xp 00000000 00:00 0"), None);
        assert_eq!(
            m("7f00-7f10 r--p 00000000 08:01 42 /usr/lib/libssl.so.3"),
            None
        );
        assert_eq!(m("garbage"), None);
    }

    /// Two different files with the same inode number, size and mtime on
    /// two devices (a co-tenant can choose all three for its own file):
    /// both are probed. Neither dedup nor the attached set may take one
    /// for the other.
    #[test]
    fn test_same_ino_size_mtime_on_two_devices_are_two_files() {
        let host = ssl_target(1, "/usr/lib/libssl.so.3", Some((8, 77, 1_700, 4096, 1_700)));
        let tenant = ssl_target(
            2,
            "/proc/2/root/usr/lib/libssl.so.3",
            Some((45, 77, 1_700, 4096, 1_700)),
        );
        for order in [
            [tenant.clone(), host.clone()],
            [host.clone(), tenant.clone()],
        ] {
            let mut targets = order.to_vec();
            dedup_targets(&mut targets);
            assert_eq!(targets.len(), 2, "both kept: {targets:?}");
        }
        let attached: std::collections::HashSet<_> = target_file_id(&tenant).into_iter().collect();
        assert!(
            !attached.contains(&target_file_id(&host).unwrap()),
            "the tenant's file attached does not count as the host's"
        );
    }

    /// Codex R12 #2: two containers of one image, each examined under its
    /// own overlay device, and a host file whose layer device and inode
    /// number a privately mounted layer could show for them. Each is
    /// attached under the identity examined: both containers (duplicate
    /// probes on a shared inode rather than a skipped file), and the host file is
    /// not taken for one of them. Nothing is reported landed here (a kernel
    /// with attach cookies), so no mapped inode merges them.
    #[test]
    fn test_each_container_mount_is_attached_and_never_hides_a_file() {
        let at = |pid: u32, dev: u64| {
            ssl_target(
                pid,
                "/proc/x/root/app",
                Some((dev, 1_585_382, 1_700, 4096, 1_700)),
            )
        };
        let targets = vec![at(1, 49), at(2, 52), at(3, 64_769)];
        let mut attached = Attached::<()>::default();
        let mut tried = Vec::new();
        attach_each(&targets, &mut attached, |t| {
            tried.push(t.pid);
            1usize.into()
        });
        assert_eq!(tried, vec![1, 2, 3]);
        for dev in [49, 52, 64_769] {
            assert!(attached.contains(&((dev, 1_585_382, 1_700, 4096, 1_700), None)));
        }
    }

    /// Delta review HIGH: an overlay file copied up (chmod) to a new upper
    /// inode keeps the device, inode, mtime and size overlayfs shows, so a
    /// key of those alone skipped every process mapping the upper inode.
    /// The ctime (reported from the inode behind the file) or the mapping's
    /// device and inode (RHEL kernels show the inode behind it) differ:
    /// both give a new key, attached again. The same key twice attaches
    /// once.
    #[test]
    fn test_a_copied_up_file_is_attached_again() {
        let lower = (49, 1_585_382, 1_700, 4096, 1_700);
        let upper_ctime = (49, 1_585_382, 1_700, 4096, 2_900);
        let at = |pid: u32, key: FileKey, mapped: Option<MappedId>| TlsTarget {
            mapped,
            ..ssl_target(pid, &format!("/proc/{pid}/root/app"), Some(key))
        };
        let lower_map = Some((0xfc << 32 | 5, 251_672_455));
        let upper_map = Some((0xfc << 32 | 5, 285_223_489));
        let mut attached = Attached::<()>::default();
        let mut tried = Vec::new();
        let mut scan = |targets: Vec<TlsTarget>, tried: &mut Vec<u32>| {
            attach_each(&targets, &mut attached, |t| {
                tried.push(t.pid);
                1usize.into()
            })
        };
        scan(vec![at(1, lower, lower_map)], &mut tried);
        // Ubuntu kernels: the mapping shows the overlay's own inode, the
        // same for both; only the ctime tells the upper inode.
        scan(
            vec![at(1, lower, None), at(2, upper_ctime, None)],
            &mut tried,
        );
        // RHEL kernels: the ctime and the mapping both differ; a process
        // still mapping the lower inode is a key of its own too.
        scan(
            vec![at(3, upper_ctime, upper_map), at(4, upper_ctime, lower_map)],
            &mut tried,
        );
        // Repeats of every key already attached: nothing more.
        scan(
            vec![
                at(5, lower, lower_map),
                at(6, upper_ctime, None),
                at(7, upper_ctime, upper_map),
            ],
            &mut tried,
        );
        assert_eq!(tried, vec![1, 1, 2, 3, 4]);
    }

    /// Delta review MED: an overlay device and inode number recycled for
    /// another file (a new container's mount) once matched a file attached
    /// earlier, and the new file was skipped. The whole [`FileKey`] is the
    /// key: another mtime, size or ctime is another file.
    #[test]
    fn test_a_recycled_device_and_inode_is_another_file() {
        let old = (52, 77, 1_700, 4096, 1_700);
        let mut attached = Attached::<()>::default();
        let mut tried = Vec::new();
        for (pid, key) in [
            (1, old),
            (2, (52, 77, 1_800, 4096, 1_700)),
            (3, (52, 77, 1_700, 8192, 1_700)),
            (4, (52, 77, 1_700, 4096, 1_900)),
            (5, old),
        ] {
            let t = ssl_target(pid, "/proc/x/root/usr/lib/libssl.so.3", Some(key));
            attach_each(&[t], &mut attached, |t| {
                tried.push(t.pid);
                1usize.into()
            });
        }
        assert_eq!(tried, vec![1, 2, 3, 4], "only the same file is skipped");
    }

    /// RHEL 8 (no attach cookies: every probe copy emits), two-container
    /// lab: three containers of one image show the binary under overlay
    /// devices 48, 59 and 70, over one layer inode (fc:05 126809331) that
    /// every process maps and the probes land on. Attaching each mount put
    /// three copies of every probe on that inode (server recall 37.7%, 92
    /// duplicates). The inode the first attach proved it landed on covers
    /// the other two. A process mapping another inode, or the same inode
    /// with another ctime (a copy-up on kernels whose maps show the
    /// overlay's inode), is attached.
    #[test]
    fn test_no_cookie_kernel_attaches_a_shared_layer_inode_once() {
        let layer: MappedId = (0xfc << 32 | 5, 126_809_331);
        let other: MappedId = (0xfc << 32 | 5, 25_410_552);
        let at = |pid: u32, dev: u64, ctime: i64, mapped: MappedId| TlsTarget {
            mapped: Some(mapped),
            ..ssl_target(
                pid,
                &format!("/proc/{pid}/root/o"),
                Some((dev, 126_809_331, 1_700, 4096, ctime)),
            )
        };
        let mut attached = Attached::<()>::default();
        let mut tried = Vec::new();
        attach_each(
            &[
                at(1, 48, 1_700, layer),
                at(2, 59, 1_700, layer),
                at(3, 70, 1_700, layer),
                at(4, 81, 1_700, other),
                at(5, 92, 2_900, layer),
            ],
            &mut attached,
            |t| {
                tried.push(t.pid);
                Attach {
                    probes: 1,
                    landed: t.mapped,
                    mnt: None,
                    links: (),
                }
            },
        );
        assert_eq!(tried, vec![1, 4, 5], "one attach per inode and ctime");
    }

    /// RHEL 8 copy-up lab: P1 maps the layer inode and is attached; a chmod
    /// copies the binary up (new ctime). The next scan attaches P1's key
    /// again, which lands on the upper inode (P1 still maps the layer one),
    /// and that landed inode covers P2 and the client mapping it: the upper
    /// inode gets one copy of the probes, not two (server recall 41.7%, 100
    /// duplicates). Another container still mapping the layer inode is
    /// covered by the first attach. On a kernel with attach cookies nothing
    /// is reported landed and every key attaches, as before.
    #[test]
    fn test_no_cookie_kernel_copy_up_attaches_the_upper_inode_once() {
        let lower: MappedId = (0xfc << 32 | 5, 58_866_894);
        let upper: MappedId = (0xfc << 32 | 5, 268_886_671);
        let at = |pid: u32, dev: u64, ctime: i64, mapped: MappedId| TlsTarget {
            mapped: Some(mapped),
            ..ssl_target(
                pid,
                &format!("/proc/{pid}/root/o"),
                Some((dev, 58_866_894, 1_700, 4096, ctime)),
            )
        };
        for cookies in [false, true] {
            let mut attached = Attached::<()>::default();
            let mut tried = Vec::new();
            // What each attach lands on: before the copy-up the layer
            // inode, after it the upper one.
            let mut scan = |targets: &[TlsTarget], lands: MappedId| {
                attach_each(targets, &mut attached, |t| {
                    tried.push(t.pid);
                    Attach {
                        probes: 1,
                        landed: (!cookies).then_some(lands),
                        mnt: None,
                        links: (),
                    }
                });
            };
            scan(&[at(1, 48, 1_700, lower)], lower);
            scan(
                &[
                    at(1, 48, 2_900, lower),
                    at(2, 48, 2_900, upper),
                    at(3, 48, 2_900, upper),
                    at(4, 59, 1_700, lower),
                ],
                upper,
            );
            let want = if cookies {
                vec![1, 1, 2, 4]
            } else {
                vec![1, 1]
            };
            assert_eq!(tried, want, "cookies: {cookies}");
        }
    }

    /// Where the probes landed is read from the agent's own mapping of the
    /// attach descriptor, and only while the file keeps the key it was
    /// examined with: a changed ctime (a copy-up between the attach and the
    /// check) reports nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_landed_inode_is_the_mapping_of_an_unchanged_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let p = std::env::temp_dir().join(format!("panopticon-landed-{}", std::process::id()));
        std::fs::write(&p, vec![7u8; 8192]).unwrap();
        let file = std::fs::File::open(&p).unwrap();
        let key = file_key(&file).unwrap();
        let dev = file.metadata().unwrap().dev();
        // glibc's encoding of st_dev, as /proc/<pid>/maps prints it.
        let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
        let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
        assert_eq!(landed_inode(&file, key), Some((major << 32 | minor, key.1)));
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(landed_inode(&file, key), None, "the key changed");
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_maps_line_at_reads_the_mapping_that_starts_there() {
        let line = "7f12a000-7f12b000 r--p 00000000 fc:05 126809331   /usr/lib/x/o";
        assert_eq!(
            maps_line_at(line, 0x7f12_a000),
            Some((0xfc << 32 | 5, 126_809_331))
        );
        assert_eq!(maps_line_at(line, 0x7f12_b000), None);
        assert_eq!(maps_line_at("garbage", 0), None);
    }

    /// Delta review HIGH, on a real file: a chmod changes the ctime the
    /// key carries, a read does not.
    #[cfg(unix)]
    #[test]
    fn test_file_key_changes_with_chmod() {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("panopticon-ctime-{}", std::process::id()));
        std::fs::write(&p, b"lib").unwrap();
        let key = || file_key(&std::fs::File::open(&p).unwrap()).unwrap();
        let before = key();
        assert_eq!(key(), before);
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let after = key();
        assert_eq!(
            (after.0, after.1, after.2, after.3),
            (before.0, before.1, before.2, before.3)
        );
        assert_ne!(after.4, before.4, "the ctime moved");
        std::fs::remove_file(&p).ok();
    }

    /// Security scan F2: a workload swaps its library's directory for a
    /// symlink to another file (a host libssl) after it was examined. The
    /// target keeps the identity of the file examined; nothing re-resolves
    /// the path, so the other file's own target is not dropped as a
    /// duplicate, nor its identity recorded as attached.
    #[cfg(unix)]
    #[test]
    fn test_dedup_ignores_a_path_swapped_after_examination() {
        let dir = std::env::temp_dir().join(format!("panopticon-f2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("host")).unwrap();
        std::fs::create_dir_all(dir.join("ctr")).unwrap();
        let host = dir.join("host/libssl.so.3");
        let own = dir.join("ctr/libssl.so.3");
        std::fs::write(&host, b"host").unwrap();
        std::fs::write(&own, b"container").unwrap();
        let key = |p: &std::path::Path| file_key(&std::fs::File::open(p).unwrap()).unwrap();
        let (host_key, own_key) = (key(&host), key(&own));
        let attacker = ssl_target(5, &own.to_string_lossy(), Some(own_key));
        // The swap: the attacker's path now leads to the host's file.
        std::fs::remove_dir_all(dir.join("ctr")).unwrap();
        std::os::unix::fs::symlink(dir.join("host"), dir.join("ctr")).unwrap();
        let mut targets = vec![
            attacker,
            ssl_target(9, &host.to_string_lossy(), Some(host_key)),
        ];
        dedup_targets(&mut targets);
        let kept: Vec<u32> = targets.iter().map(|t| t.pid).collect();
        assert_eq!(kept, vec![5, 9], "the host's target survives");
        assert_eq!(
            target_file_id(&targets[0]),
            Some((own_key, None)),
            "the examined file, not the path's file now"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    // ── resolve_elf_symbols_from_bytes ───────────────────────────────

    #[test]
    fn test_resolve_elf_symbols_invalid_data() {
        let data = b"not an elf file";
        let result = resolve_elf_symbols_from_bytes(&data[..], &["SSL_write"]);
        assert!(result.is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_resolve_elf_symbols_from_file_matches_in_memory_parse() {
        // The test binary itself is an ELF with a symbol table; the
        // range-reading file path must agree with parsing the whole file.
        let exe = std::env::current_exe().unwrap();
        let path = exe.to_str().unwrap();
        let wanted = ["main", "malloc", "rust_begin_unwind"];
        let from_file = resolve_elf_symbols(path, &wanted).unwrap();
        let bytes = std::fs::read(path).unwrap();
        let from_bytes = resolve_elf_symbols_from_bytes(&bytes[..], &wanted).unwrap();
        assert!(!from_file.is_empty());
        assert_eq!(from_file, from_bytes);
        assert!(go_build_admitted(path).is_err());
    }

    /// Write a sparse ELF64 whose SHT_SYMTAB declares `symtab_size` bytes at
    /// offset 4096. Only the headers occupy disk.
    fn write_sparse_elf(name: &str, symtab_size: u64) -> std::path::PathBuf {
        let mut elf = vec![0u8; 64 + 3 * 64 + 1]; // headers, then one NUL as strtab
        elf[..16].copy_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        elf[40..48].copy_from_slice(&64u64.to_le_bytes()); // e_shoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
        elf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx
        let mut sh = |i: usize, ty: u32, off: u64, size: u64, link: u32, ent: u64| {
            let b = 64 + i * 64;
            elf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
            elf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
            elf[b + 32..b + 40].copy_from_slice(&size.to_le_bytes());
            elf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
            elf[b + 56..b + 64].copy_from_slice(&ent.to_le_bytes());
        };
        sh(1, object::elf::SHT_SYMTAB, 4096, symtab_size, 2, 24);
        sh(2, object::elf::SHT_STRTAB, 256, 1, 0, 0);
        let path =
            std::env::temp_dir().join(format!("panopticon-f4-{name}-{}.elf", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        std::io::Write::write_all(&mut &file, &elf).unwrap();
        file.set_len(4096 + symtab_size).unwrap(); // sparse: no disk used
        path
    }

    /// F4: a symtab whose declared size is over the read budget must fail
    /// the parse before `ReadCache` allocates and zero-fills that size.
    #[test]
    fn test_huge_declared_symtab_rejected_without_allocating() {
        // Control: the same ELF with a small symtab parses.
        let small = write_sparse_elf("small", 24 * 4);
        let ok = resolve_elf_symbols(small.to_str().unwrap(), &["SSL_write"]);
        std::fs::remove_file(&small).unwrap();
        assert!(ok.is_ok(), "control ELF must parse: {ok:?}");

        let huge = write_sparse_elf("huge", 24 << 24); // 384 MiB of symbols
        let p = huge.to_str().unwrap();
        let symbols = resolve_elf_symbols(p, &["SSL_write"]);
        let go = go_build_admitted(p).ok();
        let probes = go_read_probes(p);
        std::fs::remove_file(&huge).unwrap();
        assert!(symbols.is_err(), "over-budget symtab must fail the parse");
        assert_eq!(go, None);
        assert_eq!(probes, None);
    }

    /// F8: every string lookup is charged at least MIN_STRING_CHARGE, also
    /// an empty one, so lookups (and ReadCache's entry per lookup) stop
    /// once the budget is spent.
    #[test]
    fn test_empty_string_lookups_charged() {
        let path = std::env::temp_dir().join(format!("panopticon-f8-{}", std::process::id()));
        std::fs::write(&path, vec![0u8; 4096]).unwrap();
        let (left, refused) = with_untrusted_elf(path.to_str().unwrap(), |r| {
            for off in 0..1000 {
                r.read_bytes_at_until(off..4096, 0).unwrap();
            }
            let left = r.left.get();
            r.left.set(MIN_STRING_CHARGE - 1);
            (left, r.read_bytes_at_until(2000..4096, 0).is_err())
        })
        .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(left, MAX_ELF_READ_BYTES - 1000 * MIN_STRING_CHARGE);
        assert!(refused, "an empty lookup past the budget is refused");
    }

    /// F8: a string lookup reserves the most ReadCache can keep for it
    /// before the cache is touched, and a refused read spends the budget:
    /// every later read is refused too.
    #[test]
    fn test_string_lookup_reserved_before_the_cache_and_latched() {
        let path = std::env::temp_dir().join(format!("panopticon-f8r-{}", std::process::id()));
        std::fs::write(&path, vec![0u8; 4096]).unwrap();
        let (lookup, after) = with_untrusted_elf(path.to_str().unwrap(), |r| {
            // Enough for what an empty string keeps, not for the reservation.
            r.left.set(MIN_STRING_CHARGE + 10);
            (
                r.read_bytes_at_until(0..4096, 0).is_ok(),
                r.read_bytes_at(0, 1).is_ok(),
            )
        })
        .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(!lookup, "refused before the cache allocates");
        assert!(!after, "the refusal is latched");
    }

    /// H1: OpenSSL probe offsets are file offsets, through the PT_LOAD
    /// segment that holds the symbol. The fixtures are one C file
    /// (`int SSL_write(void *s, const void *b, int n) { return n + 1; }`,
    /// `SSL_read` likewise with `n + 2`) linked as a shared object by lld
    /// (`clang -fPIC -O1 -c f.c; rust-lld -flavor gnu -shared --build-id=none`:
    /// code at file offset 0x2b0 loaded at 0x12b0, under a read-only
    /// segment at 0) and by GNU ld (`clang -fPIC -shared -O1 -fuse-ld=bfd
    /// -nostdlib -Wl,--build-id=none,-z,noseparate-code`: vaddr == offset).
    /// Expected offsets as `readelf -lsW` gives them (symbol value - p_vaddr
    /// + p_offset).
    #[test]
    fn test_openssl_offsets_are_file_offsets_lld_and_bfd() {
        let lld: &[u8] = include_bytes!("testdata/libssl-lld.so");
        let bfd: &[u8] = include_bytes!("testdata/libssl-bfd.so");
        for (linker, elf, write, read) in [("lld", lld, 0x2b0, 0x2c0), ("bfd", bfd, 0x220, 0x230)] {
            let syms = resolve_elf_symbols_from_bytes(elf, &["SSL_write", "SSL_read"]).unwrap();
            assert_eq!(syms.get("SSL_write"), Some(&write), "{linker}");
            assert_eq!(syms.get("SSL_read"), Some(&read), "{linker}");
            // The bytes there are the functions' own: lea 0x1(%rdx),%eax;
            // ret, and lea 0x2(%rdx),%eax; ret.
            assert_eq!(
                elf[write as usize..][..4],
                [0x8d, 0x42, 0x01, 0xc3],
                "{linker}"
            );
            assert_eq!(
                elf[read as usize..][..4],
                [0x8d, 0x42, 0x02, 0xc3],
                "{linker}"
            );
        }
    }

    /// H1 lab check: the offsets the agent computes for a real binary named
    /// by `PANOPTICON_ELF_OFFSETS` (an lld-linked Go or libssl, say), for
    /// comparison with `readelf -lsW`: printed, and each checked to hold
    /// the bytes the symbol table's section maps (a second derivation).
    #[cfg(target_arch = "x86_64")]
    #[test]
    #[ignore = "needs PANOPTICON_ELF_OFFSETS=<path to an ELF>"]
    fn lab_elf_offsets() {
        let path = std::env::var("PANOPTICON_ELF_OFFSETS").unwrap();
        let elf_bytes = std::fs::read(&path).unwrap();
        let elf =
            ElfFile::<object::elf::FileHeader64<object::Endianness>, _>::parse(&elf_bytes[..])
                .unwrap();
        let by_section = |name: &str| {
            let sym = elf
                .symbols()
                .chain(elf.dynamic_symbols())
                .find(|s| s.name() == Ok(name) && !s.is_undefined())?;
            let sec = elf.section_by_index(sym.section_index()?).ok()?;
            Some(sec.file_range()?.0 + (sym.address() - sec.address()))
        };
        let syms = ["SSL_write", "SSL_read", super::super::go_read::WRITE];
        for (name, off) in resolve_elf_symbols_from_bytes(&elf_bytes[..], &syms).unwrap() {
            println!("OFFSET {name} {off:#x}");
            assert_eq!(by_section(&name), Some(off), "{name}");
        }
        if let Some(r) = go_read_probes_from(&elf_bytes[..]) {
            println!(
                "OFFSET readRecordOrCCS {:#x} rets {:x?} decrypt rets {:x?}",
                r.read_record_entry, r.read_record_rets, r.decrypt_rets
            );
            assert_eq!(
                by_section(super::super::go_read::READ_RECORD),
                Some(r.read_record_entry)
            );
            assert!(
                r.read_record_rets
                    .iter()
                    .chain(&r.decrypt_rets)
                    .all(|&o| elf_bytes[o as usize] == 0xc3)
            );
        }
        if let Some(w) = go_write_probes_from(&elf_bytes[..]) {
            println!(
                "OFFSET Write {:#x} body {:#x} rets {:x?}",
                w.write_entry, w.write_body, w.write_rets
            );
            assert_eq!(
                by_section(super::super::go_read::WRITE),
                Some(w.write_entry)
            );
            assert!(w.write_rets.iter().all(|&o| elf_bytes[o as usize] == 0xc3));
        }
    }

    /// H1: a symbol in no executable segment, or an undefined one, gives
    /// no offset (no probe), rather than its virtual address.
    #[test]
    fn test_symbol_outside_executable_segment_has_no_offset() {
        use super::super::go_read::tests::{PF_RX, elf_with_layout};
        let funcs: &[(&str, &[u8])] = &[("SSL_write", &[0xc3]), ("SSL_read", &[0xc3])];
        let ro = elf_with_layout(funcs, 0x2000, &[(object::elf::PF_R, 0x1000, 0x2000, 2)]);
        assert!(
            resolve_elf_symbols_from_bytes(&ro[..], &["SSL_write"])
                .unwrap()
                .is_empty()
        );
        let half = elf_with_layout(funcs, 0x2000, &[(PF_RX, 0x1000, 0x2000, 1)]);
        let syms = resolve_elf_symbols_from_bytes(&half[..], &["SSL_write", "SSL_read"]).unwrap();
        assert_eq!(syms.get("SSL_write"), Some(&0x1000));
        assert_eq!(syms.get("SSL_read"), None);
    }

    /// F8: the symbol scan stops at the first name it cannot read, instead
    /// of looking up every remaining name.
    #[test]
    fn test_symbol_scan_stops_at_unreadable_name() {
        use super::super::go_read::tests::{NoStrings, elf_with_functions};
        let elf = elf_with_functions(&[("a", &[0xc3]), ("b", &[0xc3]), ("SSL_write", &[0xc3])]);
        let lookups = std::cell::Cell::new(0);
        let found = resolve_elf_symbols_from_bytes(NoStrings(&elf, &lookups), &["SSL_write"]);
        assert!(found.unwrap().is_empty());
        assert_eq!(lookups.get(), 1);
    }

    #[test]
    fn test_maps_exec_file() {
        let m = |l| maps_exec_file(l);
        assert_eq!(
            m("7f12-7f13 r-xp 00000000 08:01 12345    /usr/lib/libssl.so.3"),
            Some((
                "/usr/lib/libssl.so.3".into(),
                0x7f12,
                Some((8 << 32 | 1, 12345))
            ))
        );
        assert_eq!(
            m("1000-2000 r-xp 0 08:01 7 /opt/my app/bin"),
            Some(("/opt/my app/bin".into(), 0x1000, Some((8 << 32 | 1, 7))))
        );
        assert_eq!(m("1000-2000 r-xp 0 08:01 7 /tmp/evil (deleted)"), None);
        assert_eq!(m("1000-2000 r--p 0 08:01 7 /usr/lib/libssl.so.3"), None);
        assert_eq!(m("1000-2000 r-xp 0 00:00 0 [vdso]"), None);
        assert_eq!(m("1000-2000 r-xp 0 00:00 0"), None);
        // A device and inode that do not parse: still a candidate.
        assert_eq!(
            m("1000-2000 r-xp 0 zz 7 /usr/lib/libssl.so.3"),
            Some(("/usr/lib/libssl.so.3".into(), 0x1000, None))
        );
        assert_eq!(
            m("1000-2000 r-xp 0 103:2 x /app"),
            Some(("/app".into(), 0x1000, None))
        );
        assert_eq!(
            m("1000-2000 r-xp 0 103:2 9 /app").unwrap().2,
            Some((0x103 << 32 | 2, 9))
        );
    }

    /// Codex: a FIFO at a mapped path is refused at once, by every opener
    /// of workload files (examination and attach), instead of blocking
    /// open(2) forever for want of a writer.
    #[cfg(unix)]
    #[test]
    fn test_workload_fifo_refused_without_blocking() {
        let dir = std::env::temp_dir().join(format!("panopticon-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("evil");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let p = fifo.to_str().unwrap().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let target = TlsTarget {
                pid: 1,
                library_path: p.clone(),
                tls_type: TlsType::GoTls {
                    write_offset: 0,
                    read: None,
                    write_guard: None,
                },
                file_key: Some((0, 0, 0, 0, 0)),
                mapped: None,
            };
            let _ = tx.send((
                open_workload_file(&p).is_err(),
                open_examined(&target).is_err(),
                resolve_elf_symbols(&p, &["SSL_write"]).is_err(),
                go_build_admitted(&p).is_err(),
            ));
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(5));
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(got, Ok((true, true, true, true)), "refused, not blocked");
        // A regular file still opens.
        let exe = std::env::current_exe().unwrap();
        assert!(open_workload_file(exe.to_str().unwrap()).is_ok());
    }

    /// Codex: a path swapped after it was pinned changes nothing: a regular
    /// file pinned then replaced by a FIFO still opens as that file, and a
    /// FIFO or character device pinned then replaced by a regular file is
    /// refused without being opened (no FIFO wait, no driver open).
    #[cfg(target_os = "linux")]
    #[test]
    fn test_workload_path_swapped_after_pinning() {
        use std::io::Read;
        let dir = std::env::temp_dir().join(format!("panopticon-swap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (path, fifo, file) = (dir.join("lib"), dir.join("fifo"), dir.join("file"));
        let mkfifo = |p: &std::path::Path| {
            let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        };
        let p = path.to_str().unwrap();

        std::fs::write(&path, b"examined").unwrap();
        mkfifo(&fifo);
        let mut f =
            open_workload_file_hooked(p, || std::fs::rename(&fifo, &path).unwrap()).unwrap();
        let mut got = String::new();
        f.read_to_string(&mut got).unwrap();
        assert_eq!(got, "examined", "the pinned file, not the FIFO swapped in");

        std::fs::remove_file(&path).unwrap();
        mkfifo(&path);
        std::fs::write(&file, b"swapped").unwrap();
        let r = open_workload_file_hooked(p, || std::fs::rename(&file, &path).unwrap());
        assert!(r.is_err(), "a pinned FIFO is refused");

        // A character device, like a watchdog: refused without its open.
        let link = dir.join("dev");
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        assert!(open_workload_file(link.to_str().unwrap()).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_resolve_elf_symbols_empty_request() {
        // Even with invalid data, requesting no symbols should still fail
        // because we validate ELF format first
        let data = b"not an elf file";
        let result = resolve_elf_symbols_from_bytes(&data[..], &[]);
        assert!(result.is_err());
    }

    // ── /proc scanning (Linux-only) ─────────────────────────────────

    #[cfg(target_os = "linux")]
    mod linux_tests {
        use super::*;

        #[test]
        fn test_is_openssl_library() {
            assert!(is_openssl_library("/usr/lib/x86_64-linux-gnu/libssl.so.3"));
            assert!(is_openssl_library("/lib/libssl.so.1.1"));
            assert!(!is_openssl_library("/usr/lib/libcrypto.so.3"));
            assert!(!is_openssl_library("/usr/bin/openssl"));
        }

        #[test]
        fn test_is_go_binary() {
            assert!(is_go_binary("/usr/local/bin/myserver"));
            assert!(!is_go_binary("/usr/lib/libssl.so.3"));
            assert!(!is_go_binary("/usr/lib/libc.so.6"));
        }

        #[test]
        fn test_scan_pid_self() {
            // Scanning our own PID should not panic (may find no TLS libs)
            let pid = std::process::id();
            let targets = scan_pid(pid);
            // We don't assert specific results because the test runner
            // may or may not link OpenSSL, but it should not crash.
            let _ = targets;
        }

        #[test]
        fn test_scan_pid_nonexistent() {
            // Scanning a nonexistent PID should return empty, not error
            let targets = scan_pid(999_999_999);
            assert!(targets.is_empty());
        }

        #[test]
        fn test_parse_proc_maps_self() {
            let pid = std::process::id();
            let libs = parse_proc_maps(pid).expect("should read own maps");
            // We should find at least some executable mappings
            assert!(
                !libs.is_empty(),
                "should have at least one executable mapping"
            );
        }
    }
}
