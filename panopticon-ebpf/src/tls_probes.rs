//! TLS interception uprobes for capturing plaintext before/after encryption.
//!
//! Attaches to OpenSSL's `SSL_write`/`SSL_read`, their `_ex` variants (what
//! OpenSSL 1.1.1+ applications such as CPython, curl and nginx call), and Go's
//! `crypto/tls.(*Conn).Write`. Captures the plaintext buffer contents and
//! emits TlsData events tagged with the connection object pointer (`SSL*`,
//! `*tls.Conn`) so user space can tell connections apart. `SSL_new`'s
//! return sends a TlsNew record, so a connection that gets a destroyed
//! object's address is not read as the old one. User space starts every
//! TLS key latched, OpenSSL and Go alike (protocol/fsm.rs `start_tls`); Go
//! records still carry their process stamp (`PROC_EPOCH`), which nothing in
//! user space reads yet (a clean-start proof is a separate design).
//!
//! Go received plaintext is not taken from the caller's `Read` buffer, whose
//! lifetime a probe cannot establish, but from each record as
//! `(*halfConn).decrypt` returns it, in the connection's own input buffer
//! (`go_tls_decrypt_ret`; ADR-006, "Go TLS ABI Complexity"). No uretprobe: the
//! runtime copies goroutine stacks, which breaks the return-address rewrite,
//! so returns are probed at their RET instructions.

use aya_ebpf::{
    EbpfContext,
    helpers::{
        bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_user, bpf_probe_read_user_buf,
    },
    macros::{fentry, kprobe, tracepoint, uprobe, uretprobe},
    programs::{FEntryContext, ProbeContext, RetProbeContext, TracePointContext},
};
use panopticon_common::{
    DataEvent, Direction, EventType, MAX_PAYLOAD_SIZE, TLS_NEW_CLEAN, TLS_NEW_IO, TlsLibrary,
};

use crate::maps::{
    CONFIG, DATA_EVENTS_PERF, EVENT_SCRATCH, GO_GUARD_CALLS, GO_READ_CALLS, PROC_EPOCH, SizedEvent,
    SockTuple, TLS_ACTIVE, TLS_CALL, TLS_CALL_EMPTY, TLS_CALL_FILLED, TLS_CALL_POISONED,
    TLS_CONN_ADDR, TLS_HIT, TLS_NEW_CALL, TLS_SCRATCH, TlsCall, TlsConnKey, TlsHit, TlsHitKey,
    TlsReadArgs, pid_allowed, shard_for, shard_reserve, shard_reserve_as, shard_submit_flags,
    shard_submit_flags_for,
};
use crate::sock_capture::read_sock_tuple;
use panopticon_common::scope::STREAM_OFF_UNKNOWN;
use panopticon_common::{
    GO_EPOCH_LOST, GO_EPOCH_MASK, GO_GUARD_NEST, GO_GUARD_RUNNING, GoGuardCalls, GoReadCall,
    GoReadKey,
};

// ── One emit per probe hit, whatever the number of probe copies ──────────

/// `TLS_HIT` sites: the probes that emit at the hit itself, so each copy of
/// them would emit the record again (`first_copy`).
const SITE_SSL_WRITE: u64 = 1;
const SITE_SSL_WRITE_EX: u64 = 2;
const SITE_GO_WRITE: u64 = 3;
const SITE_GO_DECRYPT: u64 = 4;

/// Copies of one hit run within this of each other (ns): an older state is
/// another hit's, and never suppresses.
const HIT_WINDOW_NS: u64 = 10_000_000;

/// Whether this copy of a probe is the one that emits for the hit it runs
/// for. A file attached through several mount paths (each container of an
/// image: overlayfs gives each its own path to one inode) carries one copy
/// of each probe per attach: the kernel registers them all on one uprobe
/// (inode and offset), and at each hit runs every copy once, in sequence,
/// on this thread, with the same registers. Each copy is told apart by its
/// attach cookie (bit 1..=63, loader.rs `attach_uprobe_once`). A copy
/// suppresses only when this thread's state (`TLS_HIT`) is of a hit at the
/// same instruction and stack pointer, written within `HIT_WINDOW_NS`, and
/// does not yet hold its own bit: another copy already ran for this hit.
/// A copy that finds its own bit set has already run for that hit, so this
/// is a new hit (a real call repeated with the same stack pointer and
/// arguments included): it starts the state anew and emits. Every hit
/// therefore emits at least once: its copies include, at the latest, the
/// copy whose bit the state was started with. A copy is detached only
/// when its filesystem is mounted in no live namespace (a container ended)
/// or its file was unlinked, and no process maps it, unless an equivalent
/// copy on the same inode stays, or when the code it is on was rewritten
/// (proc_scanner.rs `Attached::release_unused`): a process
/// that runs the file keeps a copy on it. A hit is lost only if every copy
/// that ran for the previous hit on the same thread and stack pointer was
/// detached, and a new copy attached, within those 10 ms. Without a cookie (0: a kernel without attach
/// cookies, or the plain program), with an unreadable or unstorable state,
/// or with bits shared by two copies, a copy emits: a duplicate, never a
/// lost record.
#[inline(always)]
fn first_copy<const DEDUP: bool>(ctx: &ProbeContext, site: u64) -> bool {
    if !DEDUP {
        return true;
    }
    // SAFETY: a helper call on this program's context.
    let cookie = unsafe { aya_ebpf::helpers::generated::bpf_get_attach_cookie(ctx.as_ptr()) };
    if cookie == 0 || cookie > 63 {
        return true;
    }
    let bit = 1u64 << cookie;
    let key = TlsHitKey {
        pid_tgid: bpf_get_current_pid_tgid(),
        site,
    };
    let (ip, sp) = (user_ip(ctx.regs), user_sp(ctx.regs));
    // SAFETY: a monotonic clock read.
    let now = unsafe { bpf_ktime_get_ns() };
    if let Some(h) = TLS_HIT.get_ptr_mut(&key) {
        // SAFETY: this thread's own entry (maps.rs TLS_HIT); a recycled
        // element only makes a copy emit.
        unsafe {
            let fresh = now.wrapping_sub((*h).ts) < HIT_WINDOW_NS;
            if fresh && (*h).ip == ip && (*h).sp == sp && (*h).seen & bit == 0 {
                (*h).seen |= bit;
                (*h).ts = now;
                return false;
            }
            (*h).ip = ip;
            (*h).sp = sp;
            (*h).ts = now;
            (*h).seen = bit;
        }
        return true;
    }
    let hit = TlsHit {
        ip,
        sp,
        ts: now,
        seen: bit,
    };
    let _ = TLS_HIT.insert(&key, &hit, 0);
    true
}

/// Instruction pointer of a probe's registers.
#[inline(always)]
#[cfg(bpf_target_arch = "x86_64")]
fn user_ip(regs: *const aya_ebpf::bindings::pt_regs) -> u64 {
    unsafe { (*regs).rip }
}

#[inline(always)]
#[cfg(not(bpf_target_arch = "x86_64"))]
fn user_ip(regs: *const aya_ebpf::bindings::pt_regs) -> u64 {
    unsafe { (*regs).pc }
}

/// Mark `conn` as the TLS connection this thread is doing I/O for, so the
/// socket hooks below can attach its addresses.
#[inline(always)]
fn mark_active(conn: u64) {
    if conn == 0 {
        return;
    }
    if let Some(slot) = TLS_ACTIVE.get_ptr_mut(0) {
        unsafe {
            (*slot).pid_tgid = bpf_get_current_pid_tgid();
            (*slot).conn = conn;
        }
    }
}

// ── Socket kprobes: TLS connection → addresses ─────────────────────────────

/// `tcp_sendmsg(sk, msg, size)` / `tcp_recvmsg(sk, ...)`: when called from
/// inside a hooked TLS call, record that connection's socket tuple. The
/// marker is consumed so later plain-TCP I/O on the same thread is not
/// attributed to it. Overwrites, so a connection object reused for a new
/// connection (same `SSL*` after free/alloc) gets the new addresses.
///
/// Hooked through the `sock:sock_send_length` / `sock:sock_recv_length`
/// tracepoints where available (stable ABI, kernel 6.3+), else fentry (BTF
/// trampolines), else kprobes. These record only in unscoped `full`.
///
/// Restricted modes (ADR-014, "Decision") keep no cross-call address
/// cache and use the `*_scoped` fentry programs only. An address belongs to
/// exactly one OpenSSL call: its entry probe opens the thread's `TLS_CALL`
/// slot, the scoped fentry fills it from the call's socket I/O, and the
/// call's return probe consumes it (`SSL_write*` is emitted at return in
/// these modes for that reason), only if the slot is this frame's
/// (`end_call`) and its socket was checked under the generation the
/// emitting call is in scope under (`tls_header`). A thread inside a TLS call can still do
/// I/O on a socket that is out of scope (a memory BIO, a socket received
/// from another process), so the socket itself must be in scope under the
/// current generation (`sock_capture::sock_addr_checked`). That check needs
/// the socket's `SOCK_STATE`, and `bpf_sk_storage_get` is offered to
/// tracing (fentry) programs only, not to tracepoint or kprobe programs.
/// Go TLS is addressless in these modes: writes have no return probe, and
/// a record read belongs to a goroutine, not to the thread the fentry sees.
#[tracepoint]
pub fn tls_sock_send_length(ctx: TracePointContext) {
    let _ = try_tls_sock_length(&ctx);
}

#[tracepoint]
pub fn tls_sock_recv_length(ctx: TracePointContext) {
    let _ = try_tls_sock_length(&ctx);
}

/// Both tracepoints share one layout (see
/// /sys/kernel/tracing/events/sock/sock_send_length/format):
/// `void *sk` at 8, `u16 family` at 16, `u16 protocol` at 18.
///
/// These fire for every socket send/receive on the node, so the cheap
/// "is this thread inside a TLS call" lookup comes before any field read.
#[inline(always)]
fn try_tls_sock_length(ctx: &TracePointContext) -> Result<(), ()> {
    const AF_INET: u16 = 2;
    const IPPROTO_TCP: u16 = 6;
    let pid_tgid = bpf_get_current_pid_tgid();
    let Some(conn) = take_active_if_on(pid_tgid) else {
        return Ok(());
    };
    let family: u16 = unsafe { ctx.read_at(16) }.map_err(|_| ())?;
    let protocol: u16 = unsafe { ctx.read_at(18) }.map_err(|_| ())?;
    if family != AF_INET || protocol != IPPROTO_TCP {
        return Ok(());
    }
    let sk: u64 = unsafe { ctx.read_at(8) }.map_err(|_| ())?;
    record_unscoped(pid_tgid, conn, sk as *const u8)
}

#[fentry(function = "tcp_sendmsg")]
pub fn tls_tcp_sendmsg_fentry(ctx: FEntryContext) -> u32 {
    let _ = try_tls_tcp_io(ctx.arg(0));
    0
}

#[fentry(function = "tcp_recvmsg")]
pub fn tls_tcp_recvmsg_fentry(ctx: FEntryContext) -> u32 {
    let _ = try_tls_tcp_io(ctx.arg(0));
    0
}

/// Restricted modes: fill this thread's call slot (see above).
#[fentry(function = "tcp_sendmsg")]
pub fn tls_tcp_sendmsg_scoped(ctx: FEntryContext) -> u32 {
    let _ = try_tls_tcp_io_scoped(ctx.arg(0));
    0
}

#[fentry(function = "tcp_recvmsg")]
pub fn tls_tcp_recvmsg_scoped(ctx: FEntryContext) -> u32 {
    let _ = try_tls_tcp_io_scoped(ctx.arg(0));
    0
}

/// The first in-scope socket seen in the call gives it its address; a
/// second socket seen, or any seen socket that fails the check, poisons the
/// slot so the call carries no address. "Seen" is I/O by this thread on the
/// CPU holding its TLS_ACTIVE marker: after a CPU migration, I/O neither
/// fills nor poisons. Any I/O of the thread in the call's interval counts
/// (a signal handler, a BIO callback), so the label can be another in-scope
/// socket of the same process under the same generation (a known label
/// limitation, not a scope leak).
#[inline(always)]
fn try_tls_tcp_io_scoped(sk: *mut core::ffi::c_void) -> Result<(), ()> {
    let pid_tgid = bpf_get_current_pid_tgid();
    // Cheap per-CPU prefilter (not consumed: the call may do more I/O),
    // before a hash lookup on every TCP send/receive on the node.
    if !peek_active(pid_tgid) || !crate::sock_capture::tls_capture_on() {
        return Ok(());
    }
    let Some(call) = TLS_CALL.get_ptr_mut(&pid_tgid) else {
        return Ok(());
    };
    // Only this thread reads or writes its slot (maps.rs TLS_CALL).
    let state = unsafe { (*call).state };
    if state == TLS_CALL_POISONED {
        return Ok(());
    }
    match crate::sock_capture::sock_addr_checked(sk) {
        Some((cookie, g, (local_addr, remote_addr, local_port, remote_port)))
            if state == TLS_CALL_EMPTY =>
        unsafe {
            (*call).cookie = cookie;
            (*call).scope_gen = g;
            (*call).tuple = SockTuple {
                local_addr,
                remote_addr,
                local_port,
                remote_port,
            };
            (*call).state = TLS_CALL_FILLED;
        },
        // The same socket again, checked afresh: under this generation now.
        Some((cookie, g, _)) if cookie == unsafe { (*call).cookie } => unsafe {
            (*call).scope_gen = g;
        },
        _ => unsafe { (*call).state = TLS_CALL_POISONED },
    }
    Ok(())
}

#[kprobe]
pub fn tls_tcp_sendmsg(ctx: ProbeContext) {
    if let Some(sk) = ctx.arg(0) {
        let _ = try_tls_tcp_io(sk);
    }
}

#[kprobe]
pub fn tls_tcp_recvmsg(ctx: ProbeContext) {
    if let Some(sk) = ctx.arg(0) {
        let _ = try_tls_tcp_io(sk);
    }
}

#[inline(always)]
fn try_tls_tcp_io(sk: *const u8) -> Result<(), ()> {
    let pid_tgid = bpf_get_current_pid_tgid();
    match take_active_if_on(pid_tgid) {
        Some(conn) => record_unscoped(pid_tgid, conn, sk),
        None => Ok(()),
    }
}

/// The unscoped programs (tracepoint, fentry, kprobe) record nothing in a
/// restricted mode, whatever attached them.
#[inline(always)]
fn record_unscoped(pid_tgid: u64, conn: u64, sk: *const u8) -> Result<(), ()> {
    if !panopticon_common::scope::is_unscoped_full(crate::sock_capture::scope_mode()) {
        return Ok(());
    }
    record_conn_addr(pid_tgid, conn, sk)
}

/// The marker (`take_active`), only while TLS capture is on: the cheap
/// per-CPU check first, then the capture flags, before the marker is
/// consumed or any socket field read.
#[inline(always)]
fn take_active_if_on(pid_tgid: u64) -> Option<u64> {
    if !peek_active(pid_tgid) || !crate::sock_capture::tls_capture_on() {
        return None;
    }
    take_active(pid_tgid)
}

/// TLS capture off: a return probe only clears what this thread's entry
/// probe left, and collects nothing.
#[inline(always)]
fn forget_call(pid_tgid: u64) {
    let _ = TLS_SCRATCH.remove(&pid_tgid);
    let _ = TLS_CALL.remove(&pid_tgid);
    let _ = take_active(pid_tgid);
}

/// Whether this CPU's marker says this thread is inside a TLS call.
#[inline(always)]
fn peek_active(pid_tgid: u64) -> bool {
    match TLS_ACTIVE.get(0) {
        Some(a) => a.conn != 0 && a.pid_tgid == pid_tgid,
        None => false,
    }
}

/// Restricted modes: whether TLS addresses come from per-call slots.
#[inline(always)]
fn restricted() -> bool {
    !panopticon_common::scope::is_unscoped_full(crate::sock_capture::scope_mode())
}

/// User stack pointer of a probe's registers.
#[inline(always)]
#[cfg(bpf_target_arch = "x86_64")]
fn user_sp(regs: *const aya_ebpf::bindings::pt_regs) -> u64 {
    unsafe { (*regs).rsp }
}

#[inline(always)]
#[cfg(not(bpf_target_arch = "x86_64"))]
fn user_sp(regs: *const aya_ebpf::bindings::pt_regs) -> u64 {
    unsafe { (*regs).sp }
}

/// What a return pops off the stack: the return address on x86_64 (pushed
/// by `call`; the uretprobe sees the stack pointer after `ret`), nothing on
/// arm64 (`bl` keeps it in the link register).
#[cfg(bpf_target_arch = "x86_64")]
const RET_SP_ADJ: u64 = 8;
#[cfg(not(bpf_target_arch = "x86_64"))]
const RET_SP_ADJ: u64 = 0;

/// Whether a slot was opened by the entry of the call returning now.
#[inline(always)]
fn same_frame(entry_sp: u64, ret_sp: u64) -> bool {
    entry_sp != 0 && entry_sp.wrapping_add(RET_SP_ADJ) == ret_sp
}

/// The address a consumed call carries (`ok` != 0), with the generation its
/// socket was checked in scope under. Plain integers with no padding and
/// always fully written: the RHEL 8 verifier rejects reading stack bytes
/// that one path left unwritten (an `Option` of a struct does that).
#[derive(Clone, Copy)]
struct CallAddr {
    ok: u32,
    scope_gen: u32,
    local_addr: u32,
    remote_addr: u32,
    local_port: u16,
    remote_port: u16,
}

const NO_ADDR: CallAddr = CallAddr {
    ok: 0,
    scope_gen: 0,
    local_addr: 0,
    remote_addr: 0,
    local_port: 0,
    remote_port: 0,
};

/// What a return probe takes from its call slot (`found` != 0 only for a
/// slot opened by this frame's entry). Same layout rules as `CallAddr`.
#[derive(Clone, Copy)]
struct Ended {
    conn: u64,
    buf: u64,
    len: u64,
    aux: u64,
    found: u32,
    addr: CallAddr,
}

/// Restricted modes: open this thread's call slot, replacing whatever a
/// call whose return probe never ran left behind.
#[inline(always)]
fn begin_call(ctx: &ProbeContext, conn: u64, buf: u64, len: u64, aux: u64) {
    let pid_tgid = bpf_get_current_pid_tgid();
    let call = TlsCall {
        conn,
        buf,
        len,
        aux,
        cookie: 0,
        entry_sp: user_sp(ctx.regs),
        tuple: SockTuple {
            local_addr: 0,
            remote_addr: 0,
            local_port: 0,
            remote_port: 0,
        },
        state: TLS_CALL_EMPTY,
        scope_gen: 0,
        _pad: 0,
    };
    if TLS_CALL.insert(&pid_tgid, &call, 0).is_err() {
        let _ = TLS_CALL.remove(&pid_tgid);
    }
}

/// Restricted modes, an entry probe that opens no call: drop any slot left
/// behind, so this call's return probe cannot consume it.
#[inline(always)]
fn drop_call() {
    let _ = TLS_CALL.remove(&bpf_get_current_pid_tgid());
}

/// The call slot of this thread, consumed whatever it holds (nothing
/// survives the call), and returned only if it belongs to the frame
/// returning now. A slot from another frame (a nested call, or an inner
/// call whose return probe never ran) carries another call's buffer and
/// address: nothing is emitted from it.
/// Fields are read one by one before the delete (no copy of the whole
/// value: a large struct copy costs the verifier a byte loop).
#[inline(always)]
fn end_call(ctx: &RetProbeContext, pid_tgid: u64) -> Ended {
    let mut e = Ended {
        conn: 0,
        buf: 0,
        len: 0,
        aux: 0,
        found: 0,
        addr: NO_ADDR,
    };
    let Some(call) = TLS_CALL.get_ptr(&pid_tgid) else {
        return e;
    };
    // SAFETY: this thread's own slot (maps.rs TLS_CALL), read before delete.
    unsafe {
        if same_frame((*call).entry_sp, user_sp(ctx.regs)) {
            e.found = 1;
            e.conn = (*call).conn;
            e.buf = (*call).buf;
            e.len = (*call).len;
            e.aux = (*call).aux;
            if (*call).state == TLS_CALL_FILLED {
                e.addr = CallAddr {
                    ok: 1,
                    scope_gen: (*call).scope_gen,
                    local_addr: (*call).tuple.local_addr,
                    remote_addr: (*call).tuple.remote_addr,
                    local_port: (*call).tuple.local_port,
                    remote_port: (*call).tuple.remote_port,
                };
            }
        }
    }
    let _ = TLS_CALL.remove(&pid_tgid);
    e
}

/// The TLS connection this thread is inside a call for, if any; consumed.
#[inline(always)]
fn take_active(pid_tgid: u64) -> Option<u64> {
    let slot = TLS_ACTIVE.get_ptr_mut(0)?;
    unsafe {
        if (*slot).conn == 0 || (*slot).pid_tgid != pid_tgid {
            return None;
        }
        let conn = (*slot).conn;
        (*slot).conn = 0;
        Some(conn)
    }
}

#[inline(always)]
fn record_conn_addr(pid_tgid: u64, conn: u64, sk: *const u8) -> Result<(), ()> {
    let (local_addr, remote_addr, local_port, remote_port) = read_sock_tuple(sk)?;
    let key = TlsConnKey {
        conn,
        pid: (pid_tgid >> 32) as u32,
        _pad: 0,
    };
    let tuple = SockTuple {
        local_addr,
        remote_addr,
        local_port,
        remote_port,
    };
    TLS_CONN_ADDR.insert(&key, &tuple, 0).map_err(|_| ())
}

// ── OpenSSL: SSL_write ─────────────────────────────────────────────────────

/// Intercepts `SSL_write(ssl, buf, num)` — captures plaintext being written.
/// Args: ssl (arg0), buf (arg1), num (arg2).
#[uprobe]
pub fn ssl_write_entry(ctx: ProbeContext) {
    let _ = try_ssl_write_entry::<false>(&ctx);
}

/// [`ssl_write_entry`], emitting once per hit however many copies of it a
/// file carries (`first_copy`).
#[uprobe]
pub fn ssl_write_entry_dedup(ctx: ProbeContext) {
    let _ = try_ssl_write_entry::<true>(&ctx);
}

#[inline(always)]
fn try_ssl_write_entry<const DEDUP: bool>(ctx: &ProbeContext) -> Result<(), ()> {
    if !first_copy::<DEDUP>(ctx, SITE_SSL_WRITE) {
        return Ok(());
    }
    if !crate::sock_capture::tls_capture_on() {
        return Ok(());
    }
    let ssl: u64 = ctx.arg(0).ok_or(())?;
    let buf: *const u8 = ctx.arg(1).ok_or(())?;
    let num: i32 = ctx.arg(2).ok_or(())?;
    let restricted = restricted();
    if num <= 0 {
        if restricted {
            drop_call();
        }
        return Ok(());
    }
    mark_active(ssl);
    if restricted {
        // Emitted by ssl_write_ret, with this call's own address.
        begin_call(ctx, ssl, buf as u64, num as u64, 0);
        return Ok(());
    }

    emit_tls_event(
        ctx,
        ssl,
        buf,
        num as usize,
        Direction::Egress,
        TlsLibrary::OpenSsl,
        NO_ADDR,
        false,
    )
}

/// Intercepts `SSL_write_ex(ssl, buf, num, *written)`. `num` is a `size_t`;
/// without partial-write mode OpenSSL writes all of it or fails, so the
/// requested length is what goes on the wire.
#[uprobe]
pub fn ssl_write_ex_entry(ctx: ProbeContext) {
    let _ = try_ssl_write_ex_entry::<false>(&ctx);
}

/// [`ssl_write_ex_entry`], once per hit (`first_copy`).
#[uprobe]
pub fn ssl_write_ex_entry_dedup(ctx: ProbeContext) {
    let _ = try_ssl_write_ex_entry::<true>(&ctx);
}

#[inline(always)]
fn try_ssl_write_ex_entry<const DEDUP: bool>(ctx: &ProbeContext) -> Result<(), ()> {
    if !first_copy::<DEDUP>(ctx, SITE_SSL_WRITE_EX) {
        return Ok(());
    }
    if !crate::sock_capture::tls_capture_on() {
        return Ok(());
    }
    let ssl: u64 = ctx.arg(0).ok_or(())?;
    let buf: *const u8 = ctx.arg(1).ok_or(())?;
    let num: u64 = ctx.arg(2).ok_or(())?;
    let restricted = restricted();
    if num == 0 || num > u32::MAX as u64 {
        if restricted {
            drop_call();
        }
        return Ok(());
    }
    mark_active(ssl);
    if restricted {
        let written: u64 = ctx.arg(3).ok_or(())?;
        begin_call(ctx, ssl, buf as u64, num, written);
        return Ok(());
    }

    emit_tls_event(
        ctx,
        ssl,
        buf,
        num as usize,
        Direction::Egress,
        TlsLibrary::OpenSsl,
        NO_ADDR,
        false,
    )
}

/// Return probe for `SSL_write` and `SSL_write_ex`, restricted modes only
/// (attached only there): emits the plaintext the entry saved, which the
/// caller's buffer still holds, with the address this call's own socket
/// I/O gave it. The scope check runs here, in the probe that copies.
/// `SSL_write` returns the byte count; `SSL_write_ex` returns 1 and stores
/// the count through `written`.
#[uretprobe]
pub fn ssl_write_ret(ctx: RetProbeContext) {
    let _ = try_ssl_write_ret(&ctx);
}

#[inline(always)]
fn try_ssl_write_ret(ctx: &RetProbeContext) -> Result<(), ()> {
    let pid_tgid = bpf_get_current_pid_tgid();
    if !crate::sock_capture::tls_capture_on() {
        forget_call(pid_tgid);
        return Ok(());
    }
    let call = end_call(ctx, pid_tgid);
    if call.found == 0 {
        return Ok(()); // no call opened by this frame's entry probe
    }
    let _ = take_active(pid_tgid);
    let ret = ctx.ret::<i32>();
    if ret <= 0 {
        return Ok(());
    }
    let len = if call.aux == 0 {
        ret as u64
    } else {
        unsafe { bpf_probe_read_user(call.aux as *const u64) }.map_err(|_| ())?
    };
    if len == 0 || len > call.len {
        return Ok(());
    }
    emit_tls_event(
        ctx,
        call.conn,
        call.buf as *const u8,
        len as usize,
        Direction::Egress,
        TlsLibrary::OpenSsl,
        call.addr,
        false,
    )
}

// ── OpenSSL: SSL_read ──────────────────────────────────────────────────────

/// Intercepts `SSL_read(ssl, buf, num)` entry — stashes the arguments.
/// The actual data isn't available until the function returns with the
/// number of bytes read, so `begin_read` saves them for the return probe.
#[uprobe]
pub fn ssl_read_entry(ctx: ProbeContext) {
    let _ = try_ssl_read_entry(&ctx);
}

#[inline(always)]
fn try_ssl_read_entry(ctx: &ProbeContext) -> Result<(), ()> {
    if !crate::sock_capture::tls_capture_on() {
        return Ok(());
    }
    let ssl: u64 = ctx.arg(0).ok_or(())?;
    let buf: u64 = ctx.arg(1).ok_or(())?;
    begin_read(ctx, ssl, buf, 0);
    Ok(())
}

/// Intercepts `SSL_read_ex(ssl, buf, num, *readbytes)` entry. Shares the
/// return probe with `SSL_read`; a non-zero `readbytes` pointer tells it
/// which return convention applies.
#[uprobe]
pub fn ssl_read_ex_entry(ctx: ProbeContext) {
    let _ = try_ssl_read_ex_entry(&ctx);
}

#[inline(always)]
fn try_ssl_read_ex_entry(ctx: &ProbeContext) -> Result<(), ()> {
    if !crate::sock_capture::tls_capture_on() {
        return Ok(());
    }
    let ssl: u64 = ctx.arg(0).ok_or(())?;
    let buf: u64 = ctx.arg(1).ok_or(())?;
    let readbytes: u64 = ctx.arg(3).ok_or(())?;
    if readbytes == 0 {
        // Opens no call: drop whatever an earlier call left, so this
        // call's return probe cannot consume it.
        let pid_tgid = bpf_get_current_pid_tgid();
        let _ = TLS_SCRATCH.remove(&pid_tgid);
        let _ = TLS_CALL.remove(&pid_tgid);
        return Ok(());
    }
    begin_read(ctx, ssl, buf, readbytes);
    Ok(())
}

/// Open an OpenSSL read: restricted modes keep the arguments in the call
/// slot (`begin_call`), unscoped modes in TLS_SCRATCH, each stamped with
/// the entry's stack pointer. Owner-only, and a failed insert leaves no
/// entry at all (fails closed: the return probe emits nothing).
#[inline(always)]
fn begin_read(ctx: &ProbeContext, ssl: u64, buf: u64, readbytes: u64) {
    mark_active(ssl);
    if restricted() {
        begin_call(ctx, ssl, buf, 0, readbytes);
        return;
    }
    let pid_tgid = bpf_get_current_pid_tgid();
    let args = TlsReadArgs {
        buf,
        ssl,
        readbytes,
        ident: user_sp(ctx.regs),
    };
    if TLS_SCRATCH.insert(&pid_tgid, &args, 0).is_err() {
        let _ = TLS_SCRATCH.remove(&pid_tgid);
    }
}

/// Return probe for `SSL_read` and `SSL_read_ex` — reads the decrypted data
/// from the stashed buffer. `SSL_read` returns the byte count; `SSL_read_ex`
/// returns 1 on success and stores the count through `readbytes`.
#[uretprobe]
pub fn ssl_read_ret(ctx: RetProbeContext) {
    let _ = try_ssl_read_ret(&ctx);
}

#[inline(always)]
fn try_ssl_read_ret(ctx: &RetProbeContext) -> Result<(), ()> {
    let pid_tgid = bpf_get_current_pid_tgid();
    if !crate::sock_capture::tls_capture_on() {
        forget_call(pid_tgid);
        return Ok(());
    }

    // The marker too, if the read was served from already-buffered TLS
    // records without touching the socket.
    let _ = take_active(pid_tgid);
    // This frame's own saved arguments, consumed whatever the result: the
    // call slot in restricted modes, TLS_SCRATCH otherwise. Anything not
    // opened by this frame's entry (a nested call, a missed return) is
    // dropped and nothing is emitted from it.
    let (ssl, buf, readbytes, addr) = if restricted() {
        let call = end_call(ctx, pid_tgid);
        if call.found == 0 {
            return Ok(());
        }
        (call.conn, call.buf, call.aux, call.addr)
    } else {
        let Some(a) = TLS_SCRATCH.get_ptr(&pid_tgid) else {
            return Ok(()); // missed the entry probe
        };
        // SAFETY: this thread's own entry (maps.rs TLS_SCRATCH), read field
        // by field before the delete.
        let (ssl, buf, readbytes, ident) =
            unsafe { ((*a).ssl, (*a).buf, (*a).readbytes, (*a).ident) };
        let _ = TLS_SCRATCH.remove(&pid_tgid);
        if !same_frame(ident, user_sp(ctx.regs)) {
            return Ok(());
        }
        (ssl, buf, readbytes, NO_ADDR)
    };

    let ret = ctx.ret::<i32>();
    if ret <= 0 {
        return Ok(()); // error / would-block / closed
    }
    let len = if readbytes == 0 {
        ret as u64
    } else {
        unsafe { bpf_probe_read_user(readbytes as *const u64) }.map_err(|_| ())?
    };
    if len == 0 || len > u32::MAX as u64 {
        return Ok(());
    }

    emit_tls_event(
        ctx,
        ssl,
        buf as *const u8,
        len as usize,
        Direction::Ingress,
        TlsLibrary::OpenSsl,
        addr,
        false,
    )
}

// ── OpenSSL: SSL_new ───────────────────────────────────────────────────────

/// Return probe of `SSL_new`: the library created a connection object at
/// the returned address X. Sends a header-only `TlsNew` record keyed like
/// that object's data events (same address and pid: the same ring shard
/// and worker), which user space takes as the start of a new connection
/// on X's key.
///
/// Why the order holds: an address is returned by `SSL_new` only once
/// any earlier object at it was destroyed (the allocator hands X out
/// again only after its final free), whatever reference counts it had
/// (`SSL_up_ref`), and the earlier object's last data event was emitted
/// by an SSL_read / SSL_write probe before that destruction. The new
/// object's I/O normally comes after `SSL_new` returned, so after this
/// record; but a creation callback can read or write on X inside
/// `SSL_new`, before the record. So the entry probe marks the thread
/// (`TLS_NEW_CALL`), every TLS read or write probe that emits flags it
/// (`note_tls_io`), and a flagged call, or one whose entry was not seen,
/// sends no record: the key keeps whatever that I/O latched. Every record
/// is reserved in `shard_for(X)`, and ring reservations are serialised.
/// `SSL_free` is not a boundary (it only drops a reference), nor
/// `SSL_clear` or `SSL_dup` (same object).
///
/// Gated like the data events, per process (no socket I/O yet). A missed
/// record only leaves the key latched. An out-of-scope one counts no drop.
#[uprobe]
pub fn ssl_new_entry(_ctx: ProbeContext) {
    let _ = TLS_NEW_CALL.insert(&bpf_get_current_pid_tgid(), &TLS_NEW_CLEAN, 0);
}

/// A TLS read or write is emitting on this thread: if it is inside
/// `SSL_new`, that call's TlsNew must not be sent (see `ssl_new_entry`).
#[inline(always)]
fn note_tls_io() {
    if let Some(mark) = TLS_NEW_CALL.get_ptr_mut(&bpf_get_current_pid_tgid()) {
        // SAFETY: this thread's own entry.
        unsafe { *mark = TLS_NEW_IO };
    }
}

#[uretprobe]
pub fn ssl_new_ret(ctx: RetProbeContext) {
    let _ = try_ssl_new_ret(&ctx);
}

#[inline(always)]
fn try_ssl_new_ret(ctx: &RetProbeContext) -> Result<(), ()> {
    let pid_tgid = bpf_get_current_pid_tgid();
    // SAFETY: a plain u32 copied out at once.
    let mark = unsafe { TLS_NEW_CALL.get(&pid_tgid) }.copied();
    let _ = TLS_NEW_CALL.remove(&pid_tgid);
    let ssl = ctx.ret::<u64>();
    if ssl == 0
        || !panopticon_common::tls_new_starts_connection(mark)
        || !crate::sock_capture::tls_capture_on()
    {
        return Ok(());
    }
    send_tls_new(ssl, pid_tgid, TlsLibrary::OpenSsl)
}

/// Send the header-only `TlsNew` record of connection object `conn`, keyed
/// like its data events (same address and pid: the same ring shard and
/// worker), gated like them per process.
#[inline(always)]
fn send_tls_new(conn: u64, pid_tgid: u64, library: TlsLibrary) -> Result<(), ()> {
    let Some(scope_gen) = tls_new_scope(pid_tgid) else {
        return Ok(());
    };
    let shard = shard_for(conn);
    let Some(mut entry) = shard_reserve_as::<SizedEvent<0>>(shard) else {
        crate::maps::count_kernel_drop();
        return Ok(());
    };
    fill_tls_new(&mut entry, conn, pid_tgid, library, scope_gen);
    entry.submit(shard_submit_flags_for::<SizedEvent<0>>(shard));
    Ok(())
}

/// The scope generation a `TlsNew` of this process is emitted under, or
/// None when the process is out of scope (gated like the data events).
#[inline(always)]
fn tls_new_scope(pid_tgid: u64) -> Option<u32> {
    let pid = (pid_tgid >> 32) as u32;
    let mode = crate::sock_capture::scope_mode();
    if panopticon_common::scope::is_unscoped_full(mode) {
        pid_allowed(pid).then(crate::sock_capture::scope_gen)
    } else {
        crate::sock_capture::tls_call_scope(mode, pid).ok()
    }
}

/// Fill a reserved `TlsNew` record (header fields only, all inside the
/// reservation) and forget the addresses of any earlier object at `conn`.
#[inline(always)]
fn fill_tls_new(
    entry: &mut aya_ebpf::maps::ring_buf::RingBufEntry<SizedEvent<0>>,
    conn: u64,
    pid_tgid: u64,
    library: TlsLibrary,
    scope_gen: u32,
) {
    let pid = (pid_tgid >> 32) as u32;
    // The new object has its own sockets: no address of an earlier one.
    let _ = TLS_CONN_ADDR.remove(&TlsConnKey { conn, pid, _pad: 0 });
    let event = entry.as_mut_ptr() as *mut DataEvent;
    unsafe {
        (*event).timestamp_ns = bpf_ktime_get_ns();
        (*event).socket_cookie = conn;
        (*event).event_type = EventType::TlsNew;
        (*event).direction = Direction::Egress;
        (*event).pid = pid;
        (*event).tgid = pid_tgid as u32;
        (*event).src_addr = 0;
        (*event).dst_addr = 0;
        (*event).src_port = 0;
        (*event).dst_port = 0;
        (*event).ip_proto = 0;
        (*event).tls_library = library;
        (*event).payload_len = 0;
        (*event).orig_len = 0;
        (*event).tcp_flags = 0;
        (*event).tcp_seq = 0;
        (*event).tcp_ack = 0;
        crate::maps::clear_scope_fields(event);
        (*event).scope_gen = scope_gen;
    }
}

// ── Go TLS: crypto/tls.(*Conn).Write ──────────────────────────────────────

/// Intercepts Go TLS writes. Attached only to builds admitted as using the
/// register ABI (proc_scanner.rs `admit_go_build`):
/// - RAX: receiver (`*tls.Conn`)
/// - RBX: pointer to byte slice data
/// - RCX: length of byte slice
/// - RDI: capacity of byte slice
#[uprobe]
pub fn go_tls_write_entry(ctx: ProbeContext) {
    let _ = try_go_tls_write::<false>(&ctx);
}

/// [`go_tls_write_entry`], once per hit (`first_copy`; the stack-growth
/// prologue re-entering a call is a new hit, as for the plain probe).
#[uprobe]
pub fn go_tls_write_entry_dedup(ctx: ProbeContext) {
    let _ = try_go_tls_write::<true>(&ctx);
}

#[inline(always)]
fn try_go_tls_write<const DEDUP: bool>(ctx: &ProbeContext) -> Result<(), ()> {
    if !first_copy::<DEDUP>(ctx, SITE_GO_WRITE) {
        return Ok(());
    }
    if !crate::sock_capture::tls_capture_on() {
        return Ok(());
    }
    let (conn, buf, len) = read_go_write_args(ctx)?;
    if len == 0 {
        return Ok(());
    }
    mark_active(conn);

    // No stamp: without its RETs the probe can emit one call twice.
    emit_tls_event(
        ctx,
        conn,
        buf,
        len,
        Direction::Egress,
        TlsLibrary::GoTls,
        NO_ADDR,
        false,
    )
}

/// What [`guard_call`] found for an entering `Write`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Guard {
    /// A new call, recorded.
    New,
    /// The same call entered again before its body began: emit nothing.
    Again,
    /// A recorded call on `conn` at this depth whose body had begun: it
    /// ended without a RET seen (a panic unwound past it). Recorded anew
    /// and emitted, with the instance marked (`go_lose`): what it was is
    /// not known for sure.
    Stale,
}

/// Record the `Write` call this goroutine is entering on `conn`
/// (`GO_GUARD_CALLS`); its RETs clear it (`go_tls_guard_ret`).
/// [`Guard::Again`] only on positive evidence of the stack-check prologue
/// re-entering the call: the goroutine's innermost recorded call is on
/// `conn` at the same frame depth and has not passed its prologue
/// (`go_tls_write_body` sets `GO_GUARD_RUNNING` there). A Go function's
/// stack-growth prologue (`morestack`, also how a goroutine is preempted
/// at a function entry) jumps back to the entry before the body runs, with
/// the stack copied, so an entry probe fires again for one call; the
/// frame's depth from the stack top is unchanged by the copy. Calls nest
/// (TLS inside TLS: the outer `Write` runs the inner connection's): a
/// deeper call is pushed after the ones it runs inside; recorded calls at
/// this depth or deeper ended without a RET seen (a panic) and are dropped
/// from the slot. More than `GO_GUARD_NEST` nested, or a call that cannot
/// be stored, is an error: the call is emitted as by the unguarded probe.
/// Runs whether or not capture is on, so a call entered while capture was
/// off is known when it is entered again.
#[inline(always)]
fn guard_call(ctx: &ProbeContext, conn: u64) -> Result<Guard, ()> {
    if conn == 0 {
        return Ok(Guard::New);
    }
    let key = go_read_key(ctx, true)?;
    let depth = frame_depth(ctx, &key)?;
    // SAFETY: this goroutine's own slot, copied out at once.
    let mut calls = unsafe { GO_GUARD_CALLS.get(&key) }
        .copied()
        .unwrap_or(GoGuardCalls {
            conn: [0; GO_GUARD_NEST],
            depth: [0; GO_GUARD_NEST],
            n: 0,
        });
    let mut n = calls.n.min(GO_GUARD_NEST as u64);
    let mut found = Guard::New;
    if let Some((c, d)) = guard_at(&calls, n)
        && c == conn
        && d & !GO_GUARD_RUNNING == depth
    {
        if d & GO_GUARD_RUNNING == 0 {
            return Ok(Guard::Again);
        }
        found = Guard::Stale;
    }
    n = pop_from(&calls, n, depth);
    match n {
        0 => (calls.conn[0], calls.depth[0]) = (conn, depth),
        1 => (calls.conn[1], calls.depth[1]) = (conn, depth),
        2 => (calls.conn[2], calls.depth[2]) = (conn, depth),
        3 => (calls.conn[3], calls.depth[3]) = (conn, depth),
        _ => return Err(()),
    }
    calls.n = n + 1;
    GO_GUARD_CALLS.insert(&key, &calls, 0).map_err(|_| ())?;
    Ok(found)
}

/// Top of the goroutine's stack minus SP: at a function's entry and at its
/// RET instructions SP is the same (the return address), and a stack copy
/// keeps the difference.
#[inline(always)]
fn frame_depth(ctx: &ProbeContext, key: &GoReadKey) -> Result<u64, ()> {
    let (lo, hi) = go_stack(key.goroutine)?;
    let sp = user_sp(ctx.regs);
    if !(lo < sp && sp < hi) {
        return Err(());
    }
    Ok(hi.wrapping_sub(sp))
}

/// The innermost of the first `n` recorded calls (conn, depth), if any.
/// Constant indices only: the verifier refuses a variable stack offset.
#[inline(always)]
fn guard_at(calls: &GoGuardCalls, n: u64) -> Option<(u64, u64)> {
    match n {
        1 => Some((calls.conn[0], calls.depth[0])),
        2 => Some((calls.conn[1], calls.depth[1])),
        3 => Some((calls.conn[2], calls.depth[2])),
        4 => Some((calls.conn[3], calls.depth[3])),
        _ => None,
    }
}

/// Drop the recorded calls at `depth` or deeper from the first `n`; the
/// count left.
#[inline(always)]
fn pop_from(calls: &GoGuardCalls, mut n: u64, depth: u64) -> u64 {
    for _ in 0..GO_GUARD_NEST {
        match guard_at(calls, n) {
            Some((_, d)) if d & !GO_GUARD_RUNNING >= depth => n -= 1,
            _ => break,
        }
    }
    n
}

/// A RET instruction of `(*Conn).Write` (attached at every one): the call
/// at this frame depth is over; recorded calls deeper than it ended
/// without a RET seen and are dropped from the slot. Calls it runs inside
/// (shallower) stay recorded. A depth that cannot be read leaves the slot
/// as it is (the sweep removes it with its instance).
#[uprobe]
pub fn go_tls_guard_ret(ctx: ProbeContext) {
    let _ = try_go_tls_guard_ret(&ctx);
}

#[inline(always)]
fn try_go_tls_guard_ret(ctx: &ProbeContext) -> Result<(), ()> {
    // No epoch: the slot, if any, is left to the sweep.
    let key = go_read_key(ctx, false)?;
    // SAFETY: this goroutine's own slot, copied out at once.
    let mut calls = unsafe { GO_GUARD_CALLS.get(&key) }.copied().ok_or(())?;
    let depth = frame_depth(ctx, &key)?;
    let n = calls.n.min(GO_GUARD_NEST as u64);
    // Drop the deeper (stale) calls; the innermost left, if exactly at
    // this depth, is this RET's own call.
    let below = pop_from(&calls, n, depth.wrapping_add(1));
    let n = pop_from(&calls, below, depth);
    if n == 0 {
        let _ = GO_GUARD_CALLS.remove(&key);
    } else if n != calls.n {
        calls.n = n;
        let _ = GO_GUARD_CALLS.insert(&key, &calls, 0);
    }
    Ok(())
}

/// The first instruction of `(*Conn).Write`'s body, just past its
/// stack-check prologue (proc_scanner / go_read.rs `GoWriteProbes`): the
/// goroutine's innermost recorded call, if it is this one (its `*tls.Conn`
/// and frame depth; SP is still the entry's), began running, so an entry
/// at its depth from now on is not the prologue re-entering it. When the
/// call's `*tls.Conn` or frame depth cannot be read, the innermost recorded
/// call is marked running all the same: an entry it then meets is emitted
/// and the instance marked (`Guard::Stale`), never suppressed, so a failed
/// mark costs at most a duplicate. Emits nothing.
#[uprobe]
pub fn go_tls_write_body(ctx: ProbeContext) {
    let _ = try_go_tls_write_body(&ctx);
}

#[inline(always)]
fn try_go_tls_write_body(ctx: &ProbeContext) -> Result<(), ()> {
    let key = go_read_key(ctx, false)?;
    // No slot: no recorded call this entry could be suppressed against.
    let calls = GO_GUARD_CALLS.get_ptr_mut(&key).ok_or(())?;
    // `None`: this call is not known, so the innermost call is marked.
    let this = match (read_go_write_args(ctx), frame_depth(ctx, &key)) {
        (Ok((conn, _, _)), Ok(depth)) => Some((conn, depth)),
        _ => None,
    };
    // SAFETY: this goroutine's own slot; only this goroutine writes it.
    unsafe {
        let n = core::ptr::read_volatile(&raw const (*calls).n).min(GO_GUARD_NEST as u64);
        let i = match n {
            1 => 0,
            2 => 1,
            3 => 2,
            4 => 3,
            _ => return Ok(()),
        };
        let c = &raw const (*calls).conn[i];
        let d = &raw mut (*calls).depth[i];
        let recorded = core::ptr::read_volatile(d);
        let mark = match this {
            Some((conn, depth)) => core::ptr::read_volatile(c) == conn && recorded == depth,
            None => true,
        };
        if mark {
            core::ptr::write_volatile(d, recorded | GO_GUARD_RUNNING);
        }
    }
    Ok(())
}

/// `(*Conn).Write`'s entry where its RETs are probed (`go_tls_guard_ret`):
/// records the call (`guard_call`), then emits like `go_tls_write_entry`,
/// once per call: an entry seen again for the same call before its body
/// began (the stack-growth prologue re-entering it) emits nothing, where
/// the unguarded probe would emit the same bytes twice. A call that cannot
/// be recorded, or that finds a stale record of a call at its depth, is
/// emitted and the instance marked (`go_lose`).
#[uprobe]
pub fn go_tls_write_guarded(ctx: ProbeContext) {
    let _ = try_go_tls_write_guarded(&ctx);
}

#[inline(always)]
fn try_go_tls_write_guarded(ctx: &ProbeContext) -> Result<(), ()> {
    let (conn, buf, len) = read_go_write_args(ctx)?;
    // A call that cannot be recorded may be emitted twice: the instance's
    // records are no longer whole.
    let guard = guard_call(ctx, conn).unwrap_or(Guard::Stale);
    if guard == Guard::Stale {
        go_lose();
    }
    if guard == Guard::Again || len == 0 {
        return Ok(());
    }
    mark_active(conn);
    emit_tls_event(
        ctx,
        conn,
        buf,
        len,
        Direction::Egress,
        TlsLibrary::GoTls,
        NO_ADDR,
        true,
    )
}

/// A Go TLS record of this process instance was not emitted: set
/// `GO_EPOCH_LOST` in its `PROC_EPOCH` value, for good (no instance entry:
/// nothing to mark). A plain read-modify-
/// write: every writer of an existing entry stores the value with the bit
/// set (exec and exit remove it; the next instance's is created anew), so
/// racing writers agree.
#[inline(always)]
fn go_lose() {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if let Some(e) = PROC_EPOCH.get_ptr_mut(&tgid) {
        // SAFETY: a map value pointer; see above for the race.
        unsafe { core::ptr::write_volatile(e, core::ptr::read_volatile(e) | GO_EPOCH_LOST) };
    }
}

// ── Go TLS: received plaintext, at crypto/tls.(*halfConn).decrypt ─────────

/// Entry of `(*Conn).readRecordOrCCS`, which reads one record into
/// `c.rawInput` and decrypts it in place (`c.in.decrypt`): remember which
/// connection this goroutine is reading for (ADR-006, "Go TLS ABI Complexity").
/// Only the connection object, an identifier, is kept: no buffer.
/// Every entry replaces or removes the goroutine's slot, including while
/// capture is off.
#[uprobe]
pub fn go_tls_rrc_entry(ctx: ProbeContext) {
    let _ = try_go_tls_rrc_entry(&ctx);
}

#[inline(always)]
fn try_go_tls_rrc_entry(ctx: &ProbeContext) -> Result<(), ()> {
    let on = crate::sock_capture::tls_capture_on();
    // Off: no epoch is created, only an existing slot removed.
    let key = go_read_key(ctx, on)?;
    let conn = go_receiver(ctx);
    let saved = on
        && conn != 0
        && match go_stack(key.goroutine) {
            Ok((lo, hi)) => {
                let sp = user_sp(ctx.regs);
                let call = GoReadCall {
                    conn,
                    depth: hi.wrapping_sub(sp),
                };
                lo < sp && sp < hi && GO_READ_CALLS.insert(&key, &call, 0).is_ok()
            }
            Err(()) => false,
        };
    if saved {
        mark_active(conn);
    } else {
        let _ = GO_READ_CALLS.remove(&key);
        if on && conn != 0 {
            go_lose(); // its records will not be emitted
        }
    }
    Ok(())
}

/// A RET instruction of `(*Conn).readRecordOrCCS` (attached at every one):
/// the call is over, its slot goes.
#[uprobe]
pub fn go_tls_rrc_ret(ctx: ProbeContext) {
    if let Ok(key) = go_read_key(&ctx, false) {
        let _ = GO_READ_CALLS.remove(&key);
    }
    let _ = take_active(bpf_get_current_pid_tgid());
}

/// A RET instruction of `(*halfConn).decrypt(record) ([]byte, recordType,
/// error)` (attached at every one). Its result is a record's plaintext,
/// decrypted in place inside `c.rawInput`'s buffer, which `c` (live in the
/// calling `readRecordOrCCS`) owns and only this goroutine, holding
/// `c.in`'s lock, writes: the bytes are live and unchanged here. Emitted for
/// an application-data record without error, as the connection the
/// enclosing `readRecordOrCCS` entry saved.
#[uprobe]
pub fn go_tls_decrypt_ret(ctx: ProbeContext) {
    let _ = try_go_tls_decrypt_ret::<false>(&ctx);
}

/// [`go_tls_decrypt_ret`], once per hit (`first_copy`): the same goroutine
/// reading its next record at the same stack pointer is a new hit.
#[uprobe]
pub fn go_tls_decrypt_ret_dedup(ctx: ProbeContext) {
    let _ = try_go_tls_decrypt_ret::<true>(&ctx);
}

#[inline(always)]
fn try_go_tls_decrypt_ret<const DEDUP: bool>(ctx: &ProbeContext) -> Result<(), ()> {
    const RECORD_TYPE_APPLICATION_DATA: u64 = 23;
    if !first_copy::<DEDUP>(ctx, SITE_GO_DECRYPT) {
        return Ok(());
    }
    let (buf, len, typ, err) = go_decrypt_results(ctx);
    if err != 0 || typ & 0xff != RECORD_TYPE_APPLICATION_DATA || len == 0 || len > u32::MAX as u64 {
        return Ok(());
    }
    // From here an application-data record is returned: every way it is
    // not emitted marks the instance (`go_lose`).
    let Some((conn, ok)) = go_read_call(ctx) else {
        go_lose();
        return Ok(());
    };
    if !ok {
        go_lose();
        return Ok(());
    }
    emit_tls_event(
        ctx,
        conn,
        buf as *const u8,
        len as usize,
        Direction::Ingress,
        TlsLibrary::GoTls,
        NO_ADDR,
        true,
    )
}

/// The connection of the `readRecordOrCCS` call this decrypt RET is inside,
/// and whether it is this call's: its slot is the goroutine's, its epoch
/// still current, and decrypt is deeper on the stack. None without a slot.
#[inline(always)]
fn go_read_call(ctx: &ProbeContext) -> Option<(u64, bool)> {
    let key = go_read_key(ctx, false).ok()?;
    let c = GO_READ_CALLS.get_ptr(&key)?;
    // SAFETY: this goroutine's own slot (maps.rs GO_READ_CALLS).
    let (conn, depth) = unsafe { ((*c).conn, (*c).depth) };
    // Still the current instance after the reads: no sweep had seen the
    // epoch dead, so the element was not recycled under them.
    let current = matches!(
        PROC_EPOCH.get_ptr(&key.tgid),
        Some(e) if unsafe { *e } & GO_EPOCH_MASK == key.epoch
    );
    // decrypt runs inside that readRecordOrCCS: deeper on the stack.
    let deeper =
        go_stack(key.goroutine).is_ok_and(|(_, hi)| hi.wrapping_sub(user_sp(ctx.regs)) > depth);
    Some((conn, current && deeper))
}

/// This goroutine's key: the `g` register and the process instance
/// (`PROC_EPOCH`), created at the first entry seen if `create`.
#[inline(always)]
fn go_read_key(ctx: &ProbeContext, create: bool) -> Result<GoReadKey, ()> {
    let goroutine = go_g_register(ctx);
    if goroutine == 0 {
        return Err(());
    }
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let epoch = match PROC_EPOCH.get_ptr(&tgid) {
        Some(e) => unsafe { *e },
        None if create => {
            const BPF_NOEXIST: u64 = 1;
            // The instance's first Go probe: its epoch starts now.
            let now = unsafe { bpf_ktime_get_ns() } & GO_EPOCH_MASK;
            if PROC_EPOCH.insert(&tgid, &now, BPF_NOEXIST).is_ok() {
                now
            } else {
                // Another thread got there first, or the map is full.
                unsafe { *PROC_EPOCH.get_ptr(&tgid).ok_or(())? }
            }
        }
        None => return Err(()),
    } & GO_EPOCH_MASK;
    Ok(GoReadKey {
        tgid,
        _pad: 0,
        goroutine,
        epoch,
    })
}

/// `g.stack` (lo, hi): the first field of `runtime.g`, at offset 0 in every
/// Go release ("offset known to runtime/cgo"); used only to compare frames.
#[inline(always)]
fn go_stack(goroutine: u64) -> Result<(u64, u64), ()> {
    let s: [u64; 2] =
        unsafe { bpf_probe_read_user(goroutine as *const [u64; 2]) }.map_err(|_| ())?;
    Ok((s[0], s[1]))
}

/// The current goroutine (`g`), pinned to a register in Go's ABIInternal:
/// R14 on x86_64, X28 on arm64.
#[inline(always)]
#[cfg(bpf_target_arch = "x86_64")]
fn go_g_register(ctx: &ProbeContext) -> u64 {
    unsafe { (*ctx.regs).r14 }
}

#[inline(always)]
#[cfg(not(bpf_target_arch = "x86_64"))]
fn go_g_register(ctx: &ProbeContext) -> u64 {
    unsafe { (*ctx.regs).regs[28] }
}

/// The receiver at a method's entry: RAX on x86_64, X0 on arm64.
#[inline(always)]
#[cfg(bpf_target_arch = "x86_64")]
fn go_receiver(ctx: &ProbeContext) -> u64 {
    unsafe { (*ctx.regs).rax }
}

#[inline(always)]
#[cfg(not(bpf_target_arch = "x86_64"))]
fn go_receiver(ctx: &ProbeContext) -> u64 {
    unsafe { (*ctx.regs).regs[0] }
}

/// decrypt's results at a RET, in ABIInternal's integer result registers:
/// plaintext pointer and length, the record type, and the error's type word
/// (0 for a nil error). RAX, RBX, (RCX cap), RDI, RSI on x86_64; X0, X1,
/// (X2), X3, X4 on arm64.
#[inline(always)]
#[cfg(bpf_target_arch = "x86_64")]
fn go_decrypt_results(ctx: &ProbeContext) -> (u64, u64, u64, u64) {
    let r = unsafe { &*ctx.regs };
    (r.rax, r.rbx, r.rdi, r.rsi)
}

#[inline(always)]
#[cfg(not(bpf_target_arch = "x86_64"))]
fn go_decrypt_results(ctx: &ProbeContext) -> (u64, u64, u64, u64) {
    let r = unsafe { &(*ctx.regs).regs };
    (r[0], r[1], r[3], r[4])
}

#[inline(always)]
#[cfg(bpf_target_arch = "x86_64")]
fn read_go_write_args(ctx: &ProbeContext) -> Result<(u64, *const u8, usize), ()> {
    // Aya's ProbeContext::arg() follows the SysV ABI (rdi, rsi, rdx, ...).
    // Go methods on x86_64 use the internal ABI instead, with the receiver in
    // rax and the []byte fields in rbx/rcx/rdi.
    let regs = unsafe { &*ctx.regs };
    Ok((regs.rax, regs.rbx as *const u8, regs.rcx as usize))
}

#[inline(always)]
#[cfg(not(bpf_target_arch = "x86_64"))]
fn read_go_write_args(ctx: &ProbeContext) -> Result<(u64, *const u8, usize), ()> {
    // arm64 Go ABI: receiver and []byte fields in R0..R3, which is also
    // what arg(0..) reads.
    let conn: u64 = ctx.arg(0).ok_or(())?;
    let buf: *const u8 = ctx.arg(1).ok_or(())?;
    let len: usize = ctx.arg(2).ok_or(())?;
    Ok((conn, buf, len))
}

// ── Shared helper ──────────────────────────────────────────────────────────

/// An event's addresses: `ports` is src | dst << 16; and its
/// `stream_off` (a Go record's process stamp). No padding.
#[derive(Clone, Copy)]
#[repr(C)]
struct HdrAddr {
    src_addr: u32,
    dst_addr: u32,
    ports: u32,
    ip_proto: u32,
    stamp: u64,
}

/// Fields shared by every event of one TLS read/write, computed once.
#[derive(Clone, Copy)]
struct TlsHeader {
    conn: u64,
    pid: u32,
    tgid: u32,
    addr: HdrAddr,
    direction: Direction,
    tls_lib: TlsLibrary,
    scope_gen: u32,
}

#[inline(always)]
fn tls_header(
    conn: u64,
    direction: Direction,
    tls_lib: TlsLibrary,
    restricted: bool,
    scope_gen: u32,
    call_addr: CallAddr,
    stamp: u64,
) -> TlsHeader {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let mut h = TlsHeader {
        conn,
        pid,
        tgid: pid_tgid as u32,
        addr: HdrAddr {
            src_addr: 0,
            dst_addr: 0,
            ports: 0,
            ip_proto: 0,
            stamp,
        },
        direction,
        tls_lib,
        scope_gen,
    };
    // Unscoped: addresses are known once this connection has done socket
    // I/O inside a hooked call (see try_tls_tcp_io); zero until then.
    // Restricted: only the address of this call's own in-scope socket
    // (try_tls_tcp_io_scoped), never one cached from another call, and only
    // if the socket was checked under the generation this call is in scope
    // under now: after a narrowing it is not trusted.
    let mut t = (0u32, 0u32, 0u16, 0u16, false);
    if restricted {
        if call_addr.ok != 0 && call_addr.scope_gen == scope_gen {
            t = (
                call_addr.local_addr,
                call_addr.remote_addr,
                call_addr.local_port,
                call_addr.remote_port,
                true,
            );
        }
    } else {
        let key = TlsConnKey { conn, pid, _pad: 0 };
        if let Some(c) = unsafe { TLS_CONN_ADDR.get(&key) } {
            t = (
                c.local_addr,
                c.remote_addr,
                c.local_port,
                c.remote_port,
                true,
            );
        }
    }
    let (local_addr, remote_addr, local_port, remote_port, known) = t;
    let a = if !known {
        HdrAddr {
            src_addr: 0,
            dst_addr: 0,
            ports: 0,
            ip_proto: 0,
            stamp,
        }
    } else if direction == Direction::Egress {
        HdrAddr {
            src_addr: local_addr,
            dst_addr: remote_addr,
            ports: local_port as u32 | (remote_port as u32) << 16,
            ip_proto: 6,
            stamp,
        }
    } else {
        HdrAddr {
            src_addr: remote_addr,
            dst_addr: local_addr,
            ports: remote_port as u32 | (local_port as u32) << 16,
            ip_proto: 6,
            stamp,
        }
    };
    // Launder through a helper copy: the verifier sees helper-written bytes
    // as unknown on every path, so "no address" (constants) and an address
    // (map values) reach the chunk loop as one state, not several (each
    // walks the whole loop; ssl_read_ret ran out of budget on 5.15 and
    // RHEL 8). The copy is from this program's own stack and cannot fault;
    // its result is not checked, so no branch is added.
    // SAFETY: both pointers are to HdrAddr-sized stack objects.
    unsafe {
        aya_ebpf::helpers::generated::bpf_probe_read_kernel(
            &raw mut h.addr as *mut core::ffi::c_void,
            core::mem::size_of::<HdrAddr>() as u32,
            &raw const a as *const core::ffi::c_void,
        );
    }
    h
}

#[inline(always)]
fn emit_tls_event<C: EbpfContext>(
    ctx: &C,
    conn: u64,
    buf: *const u8,
    len: usize,
    direction: Direction,
    tls_lib: TlsLibrary,
    call_addr: CallAddr,
    go_stamped: bool,
) -> Result<(), ()> {
    note_tls_io();
    // `go_stamped`: a Go record that carries its process stamp, and whose
    // every way of not being emitted marks the instance (`go_lose`).
    let lose = || {
        if go_stamped {
            go_lose();
        }
    };
    // Decided here, before any reserve or copy, for every TLS writer.
    if !crate::sock_capture::tls_capture_on() {
        lose();
        return Ok(());
    }
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let mode = crate::sock_capture::scope_mode();
    // Stamped from the map in both branches: a constant 0 on one path and a
    // map value on the other doubles the states the verifier walks through
    // the chunk loop below (ssl_read_ret hit the 1M limit on RHEL 8).
    let mut scope_gen = crate::sock_capture::scope_gen();
    let restricted = !panopticon_common::scope::is_unscoped_full(mode);
    if !restricted {
        // Unscoped full: no selector is set (pid_filter makes the mode
        // restricted), so this check passes every process.
        if !pid_allowed(tgid) {
            lose();
            return Ok(());
        }
    } else {
        // Restricted (USER-GUIDE §4.2, "Capture scope"): the selector
        // union and the mode alone decide, and every drop is counted.
        match crate::sock_capture::tls_call_scope(mode, tgid) {
            Ok(g) => scope_gen = g,
            Err(reason) => {
                crate::maps::count_scope_drop(reason);
                lose();
                return Ok(());
            }
        }
    }
    // Read after every check above: a record emitted with the stamp left
    // nothing of the instance unmarked before it.
    let stamp = match go_stamped {
        // SAFETY: a u64 copied out at once.
        true => unsafe { PROC_EPOCH.get(&tgid) }
            .copied()
            .unwrap_or(STREAM_OFF_UNKNOWN),
        false => STREAM_OFF_UNKNOWN,
    };
    let h = tls_header(
        conn, direction, tls_lib, restricted, scope_gen, call_addr, stamp,
    );
    let use_ringbuf = match CONFIG.get(panopticon_common::CONFIG_USE_RINGBUF) {
        Some(&v) => v != 0,
        None => true,
    };
    if !use_ringbuf {
        // PerfEventArray path (kernels < 5.8): one event per call, on the
        // per-CPU scratch map (DataEvent far exceeds the BPF stack).
        let Some(event) = EVENT_SCRATCH.get_ptr_mut(0) else {
            lose();
            return Ok(());
        };
        unsafe {
            // Typed, so the zeroing is 8-byte stores, not a byte loop the
            // verifier walks 4 KiB times.
            core::ptr::write_bytes(event, 0, 1);
        }
        populate_tls_event(event, &h, buf, len);
        DATA_EVENTS_PERF.output(ctx, unsafe { &*event }, 0);
        return Ok(());
    }
    // One TLS read/write routinely carries a full 16KB record or more, i.e.
    // several protocol frames. Emit it as consecutive MAX_PAYLOAD_SIZE
    // events (up to MAX_TLS_CHUNKS) so parsers see the stream contiguously;
    // a single truncated event left a gap across frame boundaries, which
    // e.g. HTTP/2 can only recover from by resetting (losing HPACK state).
    // The last chunk's orig_len carries whatever is left uncaptured. The
    // loop body is kept branch-light: the verifier walks every iteration.
    // Every chunk of one connection object goes to the same shard, in order.
    let shard = shard_for(conn);
    // Full chunks first: their payload is copied whole (a failed
    // bpf_probe_read_user zeroes its destination), so every published byte
    // is written without clearing anything.
    let mut off = 0usize;
    for _ in 0..MAX_TLS_CHUNKS - 1 {
        if len - off <= MAX_PAYLOAD_SIZE {
            break;
        }
        let Some(mut entry) = shard_reserve(shard) else {
            crate::maps::count_kernel_drop();
            lose();
            return Ok(()); // RingBuf full — drop
        };
        populate_tls_event(
            entry.as_mut_ptr(),
            &h,
            unsafe { buf.add(off) },
            MAX_PAYLOAD_SIZE,
        );
        entry.submit(shard_submit_flags(shard));
        off += MAX_PAYLOAD_SIZE;
    }
    // The last chunk carries the rest (orig_len counts what is left
    // uncaptured). Its copy may be short: ring memory is not zeroed and
    // user space maps all of it, so the payload is cleared before the copy
    // (once per call, outside the loop: inside it, ssl_write_ret no longer
    // fit the verifier on 5.15 and RHEL 8).
    if off < len {
        let Some(zeros) = crate::maps::ZEROS.get_ptr(0) else {
            lose();
            return Ok(());
        };
        let Some(mut entry) = shard_reserve(shard) else {
            crate::maps::count_kernel_drop();
            lose();
            return Ok(());
        };
        let event = entry.as_mut_ptr();
        unsafe {
            crate::maps::zero_payload((*event).payload.as_mut_ptr(), zeros);
        }
        populate_tls_event(event, &h, unsafe { buf.add(off) }, len - off);
        entry.submit(shard_submit_flags(shard));
    }
    Ok(())
}

/// Chunks emitted per TLS read/write (MAX_PAYLOAD_SIZE each): 16KB, one
/// full TLS record. The verifier walks every chunk separately; 16 chunks
/// made the TLS programs too complex to load.
const MAX_TLS_CHUNKS: usize = 4;

/// Populate a TLS DataEvent. Shared between RingBuf and PerfEventArray paths.
#[inline(always)]
fn populate_tls_event(event: *mut DataEvent, h: &TlsHeader, buf: *const u8, len: usize) {
    // SAFETY: writing to reserved RingBuf memory or the per-CPU scratch event.
    unsafe {
        (*event).timestamp_ns = bpf_ktime_get_ns();
        // No socket in uprobe context: the connection object stands in for it.
        (*event).socket_cookie = h.conn;
        (*event).event_type = EventType::TlsData;
        (*event).direction = h.direction;
        (*event).pid = h.pid;
        (*event).tgid = h.tgid;
        (*event).src_addr = h.addr.src_addr;
        (*event).dst_addr = h.addr.dst_addr;
        (*event).src_port = h.addr.ports as u16;
        (*event).dst_port = (h.addr.ports >> 16) as u16;
        (*event).ip_proto = h.addr.ip_proto as u8;
        (*event).tls_library = h.tls_lib;
        (*event).tcp_flags = 0;
        (*event).tcp_seq = 0;
        (*event).tcp_ack = 0;
        crate::maps::clear_scope_fields(event);
        (*event).stream_off = h.addr.stamp;
        (*event).scope_gen = h.scope_gen;
        (*event).orig_len = len as u32;

        // Copy plaintext from user space, clamped to MAX_PAYLOAD_SIZE. The u32
        // min (not an if/else) bounds both the signed and unsigned range, which
        // the 5.15 verifier needs on the dead chunk paths it still walks.
        let copy_len = (len as u32).min(MAX_PAYLOAD_SIZE as u32) as usize;
        (*event).payload_len = copy_len as u32;

        if copy_len > 0 {
            let dst = core::slice::from_raw_parts_mut((*event).payload.as_mut_ptr(), copy_len);
            if bpf_probe_read_user_buf(buf, dst).is_err() {
                (*event).payload_len = 0;
            }
        }
    }
}
