//! Relay a TCP stream and record its forwarded bytes as packet-shaped PNCAP events.

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result};
use panopticon_common::{DataEvent, MAX_PAYLOAD_SIZE};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, sleep_until, timeout};

use super::CaptureWriter;
use super::tcp_events::{Endpoint, TcpEvents};
use crate::{export::open_private, util::monotonic_now_ns};

const IDLE: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug)]
pub(crate) struct ProxyAddresses {
    pub(crate) listen: SocketAddrV4,
    pub(crate) upstream: SocketAddrV4,
}

impl FromStr for ProxyAddresses {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (listen, upstream) = value.split_once('=').ok_or("expected LISTEN=UPSTREAM")?;
        Ok(Self {
            listen: listen
                .parse()
                .map_err(|_| "LISTEN must be an IPv4 address:port")?,
            upstream: upstream
                .parse()
                .map_err(|_| "UPSTREAM must be an IPv4 address:port")?,
        })
    }
}

pub(crate) async fn run(
    addresses: ProxyAddresses,
    out: &str,
    connections: u32,
    wait: Duration,
) -> Result<()> {
    let listener = TcpListener::bind(addresses.listen)
        .await
        .with_context(|| format!("cannot listen on {}", addresses.listen))?;
    record(listener, addresses.upstream, out, connections, wait).await
}

async fn record(
    listener: TcpListener,
    upstream: SocketAddrV4,
    out: &str,
    connections: u32,
    wait: Duration,
) -> Result<()> {
    let mut capture = CaptureWriter::new(open_private(out, false)?, monotonic_now_ns())?;
    let result = async {
        for n in 0..connections {
            let (client, peer) = timeout(wait, listener.accept())
                .await
                .with_context(|| format!("no client connected within --record-wait ({} s), after {n}/{connections} connections", wait.as_secs()))?
                .context("accepting proxy client")?;
            let server = timeout(IDLE, TcpStream::connect(upstream))
                .await
                .with_context(|| format!("timed out connecting to upstream {upstream}"))?
                .with_context(|| format!("cannot connect to upstream {upstream}"))?;
            let events = TcpEvents::new(u64::from(n) + 1, endpoint(peer)?, endpoint(server.peer_addr()?)?);
            relay(client, server, &mut capture, events)
                .await
                .with_context(|| format!("recording proxy connection {peer} to {upstream}"))?;
        }
        Ok::<_, anyhow::Error>(())
    }.await;
    let finish = capture
        .finish()
        .with_context(|| format!("finishing capture {out}"));
    result?;
    finish?;
    Ok(())
}

fn endpoint(addr: SocketAddr) -> Result<Endpoint> {
    match addr {
        SocketAddr::V4(addr) => Ok((u32::from(*addr.ip()), addr.port())),
        SocketAddr::V6(_) => anyhow::bail!("PNCAP packet addresses require IPv4"),
    }
}

struct ConnectionCapture<'a> {
    writer: &'a mut CaptureWriter<File>,
    events: TcpEvents,
    closed: [bool; 2],
    last_fin_client: bool,
}

impl ConnectionCapture<'_> {
    fn write(&mut self, mut event: DataEvent) -> io::Result<()> {
        event.timestamp_ns = monotonic_now_ns();
        self.writer.write_event(&event)
    }

    fn progress(&mut self, client: bool, payload: Option<&[u8]>) -> io::Result<()> {
        let event = if let Some(data) = payload {
            self.events.data(client, data)
        } else {
            self.closed[usize::from(client)] = true;
            self.last_fin_client = client;
            self.events.fin(client)
        };
        self.write(event)
    }
}

async fn relay(
    mut client: TcpStream,
    mut server: TcpStream,
    writer: &mut CaptureWriter<File>,
    mut events: TcpEvents,
) -> io::Result<()> {
    let handshake = events.handshake();
    let mut capture = ConnectionCapture {
        writer,
        events,
        closed: [false; 2],
        last_fin_client: false,
    };
    for event in handshake {
        capture.write(event)?;
    }

    let capture = RefCell::new(capture);
    let last_progress = Cell::new(Instant::now());
    let (client_read, client_write) = client.split();
    let (server_read, server_write) = server.split();
    let progress = |client, payload: Option<&[u8]>| {
        last_progress.set(Instant::now());
        capture.borrow_mut().progress(client, payload)
    };
    let transfer = async {
        tokio::try_join!(
            copy_direction(client_read, server_write, |payload| progress(true, payload)),
            copy_direction(server_read, client_write, |payload| progress(
                false, payload
            )),
        )
    };
    let idle = async {
        loop {
            let deadline = last_progress.get() + IDLE;
            sleep_until(deadline).await;
            if last_progress.get() + IDLE <= Instant::now() {
                break;
            }
        }
    };
    tokio::select! {
        result = transfer => { result?; }
        _ = idle => {}
    }

    // On idle, cancel both copies and close any half still open in the transcript.
    let mut capture = capture.into_inner();
    for client in [true, false] {
        if !capture.closed[usize::from(client)] {
            capture.progress(client, None)?;
        }
    }
    let ack = capture.events.ack(!capture.last_fin_client);
    capture.write(ack)
}

async fn copy_direction(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    progress: impl Fn(Option<&[u8]>) -> io::Result<()>,
) -> io::Result<()> {
    let mut buffer = [0; MAX_PAYLOAD_SIZE];
    loop {
        let n = from.read(&mut buffer).await?;
        if n == 0 {
            to.shutdown().await?;
            return progress(None);
        }
        let mut pending = &buffer[..n];
        while !pending.is_empty() {
            let written = to.write(pending).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            progress(Some(&pending[..written]))?;
            pending = &pending[written..];
        }
    }
}
