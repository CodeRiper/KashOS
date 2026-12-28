//! Live end-to-end RFC 8446 TLS 1.3 interoperability test against a real
//! OpenSSL / Python `ssl` TLS 1.3 HTTPS server over loopback TCP, plus positive
//! controls for wrong hostname, wrong CA key, expired cert, tampered record,
//! and TLS 1.2 downgrade server.

use kash_tls::handshake::{ClientState, Tls13Client};
use kash_tls::x509::{parse_x509, OID_ED25519};
use kash_tls::TlsError;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const SERVER_SCRIPT: &str = r#"
import os, socket, ssl, subprocess, sys, tempfile, threading

tmp = tempfile.mkdtemp(prefix="kash_tls13_")
ext_path = os.path.join(tmp, "ext.cnf")
with open(ext_path, "w") as f:
    f.write("basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost\n")

ca_key = os.path.join(tmp, "ca.key")
ca_crt = os.path.join(tmp, "ca.crt")
ca_der = os.path.join(tmp, "ca.der")
srv_key = os.path.join(tmp, "srv.key")
srv_csr = os.path.join(tmp, "srv.csr")
srv_crt = os.path.join(tmp, "srv.crt")

def run(args):
    subprocess.check_call(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", ca_key])
run(["openssl", "req", "-x509", "-new", "-key", ca_key, "-subj", "/CN=KashOS-Test-CA", "-days", "2", "-out", ca_crt])
run(["openssl", "x509", "-in", ca_crt, "-outform", "DER", "-out", ca_der])
run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", srv_key])
run(["openssl", "req", "-new", "-key", srv_key, "-subj", "/CN=localhost", "-out", srv_csr])
run(["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial", "-days", "2", "-extfile", ext_path, "-out", srv_crt])

ctx13 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx13.minimum_version = ssl.TLSVersion.TLSv1_3
ctx13.maximum_version = ssl.TLSVersion.TLSv1_3
ctx13.load_cert_chain(srv_crt, srv_key)

ctx12 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx12.minimum_version = ssl.TLSVersion.TLSv1_2
ctx12.maximum_version = ssl.TLSVersion.TLSv1_2
ctx12.load_cert_chain(srv_crt, srv_key)

def serve(ctx):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    req = tls.recv(4096)
                    if req:
                        body = b"KASHOS_TLS13_LIVE_OK"
                        resp = (
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Type: text/plain\r\n"
                            + f"Content-Length: {len(body)}\r\n".encode()
                            + b"Connection: close\r\n\r\n"
                            + body
                        )
                        tls.sendall(resp)
            except Exception:
                pass
    threading.Thread(target=loop, daemon=True).start()
    return port, srv

p13, s13 = serve(ctx13)
p12, s12 = serve(ctx12)
print(f"{p13} {p12} {ca_der}", flush=True)
sys.stdin.readline()
s13.close()
s12.close()
"#;

struct LiveServer {
    child: Child,
    port_13: u16,
    port_12: u16,
    ca_pubkey: [u8; 32],
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_server() -> LiveServer {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("wsl");
        c.arg("python3");
        c
    } else {
        Command::new("python3")
    };
    let mut child = cmd
        .arg("-c")
        .arg(SERVER_SCRIPT)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3 openssl tls13 server");

    let stdout = child.stdout.take().expect("stdout");
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .expect("read server ready line");
    let parts: Vec<&str> = line.trim().split_whitespace().collect();
    if parts.len() != 3 {
        let mut err_s = String::new();
        if let Some(mut se) = child.stderr.take() {
            let _ = se.read_to_string(&mut err_s);
        }
        panic!("unexpected server banner: {line:?} stderr={err_s:?}");
    }
    let port_13: u16 = parts[0].parse().unwrap();
    let port_12: u16 = parts[1].parse().unwrap();
    let ca_der = if cfg!(windows) {
        let out = Command::new("wsl")
            .args(["cat", parts[2]])
            .output()
            .expect("read ca.der from wsl");
        assert!(out.status.success(), "wsl cat ca.der failed");
        out.stdout
    } else {
        std::fs::read(parts[2]).expect("read ca.der")
    };
    let parsed = parse_x509(&ca_der).expect("parse ca.der");
    assert_eq!(parsed.spki_alg_oid, OID_ED25519);
    let ca_pubkey: [u8; 32] = parsed.spki_pubkey.try_into().expect("32-byte ed25519 pubkey");

    LiveServer {
        child,
        port_13,
        port_12,
        ca_pubkey,
    }
}

fn read_tls_record(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr)?;
    let body_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut buf = Vec::with_capacity(5 + body_len);
    buf.extend_from_slice(&hdr);
    buf.resize(5 + body_len, 0);
    stream.read_exact(&mut buf[5..])?;
    Ok(buf)
}

fn drive_handshake(
    port: u16,
    hostname: &str,
    ca_pk: [u8; 32],
    now: u64,
    tamper_server_enc_record: bool,
) -> Result<(Tls13Client, TcpStream), TlsError> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("tcp connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    let mut client = Tls13Client::new(
        hostname,
        ca_pk,
        now,
        [0x11u8; 32],
        [0x22u8; 32],
        [0x33u8; 32],
    );
    let ch = client.build_client_hello()?;
    stream.write_all(&ch).expect("send ClientHello");
    stream.flush().ok();

    let mut tampered = false;
    while !client.is_established() && client.state() != ClientState::Closed {
        let mut rec = read_tls_record(&mut stream).map_err(|_| TlsError::Truncated)?;
        if tamper_server_enc_record && rec[0] == kash_tls::CT_APPLICATION_DATA && !tampered {
            if let Some(b) = rec.get_mut(10) {
                *b ^= 0xFF;
            }
            tampered = true;
        }
        let outbound = client.process_record(&rec)?;
        for pkt in outbound {
            stream.write_all(&pkt).expect("send outbound handshake record");
        }
        stream.flush().ok();
    }
    Ok((client, stream))
}

#[test]
fn live_openssl_tls13_handshake_http_and_positive_controls() {
    let srv = start_server();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. Real RFC 8446 TLS 1.3 handshake + encrypted HTTP/1.1 GET against OpenSSL 3.5.7
    let (mut client, mut stream) =
        drive_handshake(srv.port_13, "localhost", srv.ca_pubkey, now, false)
            .expect("live TLS 1.3 handshake must succeed");
    assert!(client.is_established());

    let req = b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let enc_req = client.encrypt_app_data(req).expect("encrypt HTTP GET");
    stream.write_all(&enc_req).expect("send encrypted HTTP GET");
    stream.flush().ok();

    let mut response = Vec::new();
    for _ in 0..16 {
        let Ok(rec) = read_tls_record(&mut stream) else {
            break;
        };
        if let Some(chunk) = client.decrypt_app_data(&rec).expect("decrypt server record") {
            response.extend_from_slice(&chunk);
            if response.windows(20).any(|w| w == b"KASHOS_TLS13_LIVE_OK") {
                break;
            }
        }
        if client.state() == ClientState::Closed {
            break;
        }
    }
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.contains("HTTP/1.1 200 OK") && text.contains("KASHOS_TLS13_LIVE_OK"),
        "unexpected decrypted HTTP response: {text:?}"
    );

    // 2. Positive control: wrong hostname MUST fail with HostnameMismatch
    let err_host = drive_handshake(srv.port_13, "evil.example", srv.ca_pubkey, now, false)
        .err()
        .expect("wrong hostname must fail");
    assert_eq!(err_host, TlsError::HostnameMismatch);

    // 3. Positive control: valid but wrong pinned CA pubkey MUST fail with BadSignature
    let wrong_ca = ed25519_dalek::SigningKey::from_bytes(&[0x99u8; 32])
        .verifying_key()
        .to_bytes();
    let err_ca = drive_handshake(srv.port_13, "localhost", wrong_ca, now, false)
        .err()
        .expect("wrong CA key must fail");
    assert_eq!(err_ca, TlsError::BadSignature);

    // 4. Positive control: expired timestamp MUST fail with CertExpired
    let err_exp = drive_handshake(srv.port_13, "localhost", srv.ca_pubkey, now + 86_400 * 30, false)
        .err()
        .expect("expired cert must fail");
    assert!(matches!(err_exp, TlsError::CertExpired { .. }), "got {err_exp:?}");

    // 5. Positive control: tampered encrypted handshake record MUST fail Poly1305
    let err_tamper = drive_handshake(srv.port_13, "localhost", srv.ca_pubkey, now, true)
        .err()
        .expect("tampered encrypted record must fail");
    assert_eq!(err_tamper, TlsError::BadSignature);

    // 6. Positive control: TLS 1.2-only server MUST be rejected
    let err_12 = drive_handshake(srv.port_12, "localhost", srv.ca_pubkey, now, false)
        .err()
        .expect("TLS 1.2 server must be rejected");
    let _ = err_12;
}
