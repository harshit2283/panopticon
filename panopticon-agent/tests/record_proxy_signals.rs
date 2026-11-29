#![cfg(unix)]

use std::process::{Child, Command};
use std::time::Duration;

use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

struct Recorder(Child);

impl Drop for Recorder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn signals_flush_an_active_keep_alive_exchange() {
    for (name, signal) in [("SIGINT", libc::SIGINT), ("SIGTERM", libc::SIGTERM)] {
        timeout(Duration::from_secs(10), record_until_signal(name, signal))
            .await
            .expect(name);
    }
}

async fn record_until_signal(name: &str, signal: libc::c_int) {
    let dir = std::env::temp_dir().join(format!("panopticon-record-{name}-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let capture = dir.join("proxy.pncap");
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let addresses = format!("{proxy_addr}={}", upstream.local_addr().unwrap());
    let binary = env!("CARGO_BIN_EXE_panopticon-agent");
    drop(reservation);
    let mut recorder = Recorder(
        Command::new(binary)
            .args([
                "--privacy-mode",
                "full",
                "--record-proxy",
                &addresses,
                "--record-out",
            ])
            .arg(&capture)
            .spawn()
            .unwrap(),
    );
    // A new capture appears only after the proxy has bound its listener.
    while !capture.exists() {
        assert!(recorder.0.try_wait().unwrap().is_none());
        sleep(Duration::from_millis(10)).await;
    }
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut server, _) = upstream.accept().await.unwrap();
    client.write_all(REQUEST).await.unwrap();
    let mut request = [0; REQUEST.len()];
    server.read_exact(&mut request).await.unwrap();
    assert_eq!(request.as_slice(), REQUEST);
    server.write_all(RESPONSE).await.unwrap();
    let mut response = [0; RESPONSE.len()];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(response.as_slice(), RESPONSE);

    assert!(recorder.0.try_wait().unwrap().is_none());
    // SAFETY: signal the running child this test spawned.
    assert_eq!(
        unsafe { libc::kill(recorder.0.id() as libc::pid_t, signal) },
        0
    );
    let status = loop {
        if let Some(status) = recorder.0.try_wait().unwrap() {
            break status;
        }
        sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(status.code(), Some(0), "{name}: {status}");
    drop((client, server));

    let output = Command::new(binary)
        .args(["--privacy-mode", "full", "--decode-capture"])
        .arg(&capture)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|row| row["direction"] == "Ingress")
        .flat_map(|row| {
            base64::engine::general_purpose::STANDARD
                .decode(row["payload_b64"].as_str().unwrap())
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(response, RESPONSE, "{name}");
    std::fs::remove_dir_all(dir).unwrap();
}
