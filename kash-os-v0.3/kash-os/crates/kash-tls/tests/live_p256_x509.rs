//! Live OpenSSL 3.x ECDSA P-256 (`prime256v1`) 3-cert X.509v3 chain verification test
//! + 5 strict positive controls (wrong root CA key, tampered signature, `CA:FALSE` intermediate,
//! wrong hostname, and off-curve SEC1 public key).

use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use kash_tls::p256::verify_ecdsa_p256_sha256;
use kash_tls::x509::{parse_x509, verify_x509_chain_ecdsa_p256};
use kash_tls::TlsError;

fn run_sh(script: &str) -> Vec<u8> {
    let out = if cfg!(windows) {
        Command::new("wsl")
            .args(["bash", "-lc", script])
            .output()
            .expect("wsl bash failed")
    } else {
        Command::new("bash")
            .args(["-lc", script])
            .output()
            .expect("bash failed")
    };
    assert!(
        out.status.success(),
        "shell command failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

#[test]
fn openssl_live_p256_3cert_chain_and_controls() {
    let dir = "/tmp/kash_p256_test";
    let setup = format!(
        r#"set -euo pipefail
rm -rf {dir} && mkdir -p {dir}
openssl ecparam -name prime256v1 -genkey -noout -out {dir}/root.key
cat > {dir}/root.ext <<'EOF'
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
EOF
openssl req -new -sha256 -key {dir}/root.key -subj "/CN=KashOS Test Root P256" -out {dir}/root.csr
openssl x509 -req -sha256 -in {dir}/root.csr -signkey {dir}/root.key -days 30 -extfile {dir}/root.ext -out {dir}/root.pem
openssl x509 -in {dir}/root.pem -outform DER -out {dir}/root.der

openssl ecparam -name prime256v1 -genkey -noout -out {dir}/inter.key
openssl req -new -key {dir}/inter.key -subj "/CN=KashOS Test Inter P256" -out {dir}/inter.csr
cat > {dir}/inter_ok.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
EOF
openssl x509 -req -sha256 -in {dir}/inter.csr -CA {dir}/root.pem -CAkey {dir}/root.key -CAcreateserial -days 15 -extfile {dir}/inter_ok.ext -out {dir}/inter_ok.pem
openssl x509 -in {dir}/inter_ok.pem -outform DER -out {dir}/inter_ok.der

cat > {dir}/inter_bad.ext <<'EOF'
basicConstraints=critical,CA:FALSE
EOF
openssl x509 -req -sha256 -in {dir}/inter.csr -CA {dir}/root.pem -CAkey {dir}/root.key -CAcreateserial -days 15 -extfile {dir}/inter_bad.ext -out {dir}/inter_bad.pem
openssl x509 -in {dir}/inter_bad.pem -outform DER -out {dir}/inter_bad.der

openssl ecparam -name prime256v1 -genkey -noout -out {dir}/leaf.key
openssl req -new -key {dir}/leaf.key -subj "/CN=example.kashos" -out {dir}/leaf.csr
cat > {dir}/leaf.ext <<'EOF'
basicConstraints=CA:FALSE
subjectAltName=DNS:example.kashos,DNS:www.example.kashos
EOF
openssl x509 -req -sha256 -in {dir}/leaf.csr -CA {dir}/inter_ok.pem -CAkey {dir}/inter.key -CAcreateserial -days 7 -extfile {dir}/leaf.ext -out {dir}/leaf.pem
openssl x509 -in {dir}/leaf.pem -outform DER -out {dir}/leaf.der

# Wrong root key for negative control
openssl ecparam -name prime256v1 -genkey -noout -out {dir}/wrong_root.key
openssl req -new -x509 -sha256 -key {dir}/wrong_root.key -days 30 -subj "/CN=Wrong Root" -out {dir}/wrong_root.pem
openssl x509 -in {dir}/wrong_root.pem -outform DER -out {dir}/wrong_root.der
"#
    );
    let _ = run_sh(&setup);

    let root_der = run_sh(&format!("cat {dir}/root.der"));
    let inter_ok_der = run_sh(&format!("cat {dir}/inter_ok.der"));
    let inter_bad_der = run_sh(&format!("cat {dir}/inter_bad.der"));
    let leaf_der = run_sh(&format!("cat {dir}/leaf.der"));
    let wrong_root_der = run_sh(&format!("cat {dir}/wrong_root.der"));

    let root_parsed = parse_x509(&root_der).expect("parse root P256");
    let root_pk: [u8; 65] = root_parsed.spki_pubkey.try_into().expect("root SEC1 65B");
    let wrong_parsed = parse_x509(&wrong_root_der).expect("parse wrong root P256");
    let wrong_pk: [u8; 65] = wrong_parsed.spki_pubkey.try_into().expect("wrong root SEC1 65B");

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();

    // 1. Valid 3-cert ECDSA P-256 chain succeeds and returns the leaf's 65-byte SEC1 key.
    let leaf_pk = verify_x509_chain_ecdsa_p256(
        &[&leaf_der, &inter_ok_der],
        "example.kashos",
        now,
        &root_pk,
    )
    .expect("valid OpenSSL P-256 3-cert chain MUST verify");
    assert_eq!(leaf_pk[0], 0x04);

    // 2. Wildcard/alt SAN succeeds.
    assert!(verify_x509_chain_ecdsa_p256(
        &[&leaf_der, &inter_ok_der],
        "www.example.kashos",
        now,
        &root_pk,
    )
    .is_ok());

    // 3. Control: wrong root CA key rejected.
    assert_eq!(
        verify_x509_chain_ecdsa_p256(&[&leaf_der, &inter_ok_der], "example.kashos", now, &wrong_pk),
        Err(TlsError::BadSignature)
    );

    // 4. Control: CA:FALSE intermediate rejected.
    assert_eq!(
        verify_x509_chain_ecdsa_p256(&[&leaf_der, &inter_bad_der], "example.kashos", now, &root_pk),
        Err(TlsError::BadSignature)
    );

    // 5. Control: wrong hostname rejected.
    assert_eq!(
        verify_x509_chain_ecdsa_p256(&[&leaf_der, &inter_ok_der], "evil.example", now, &root_pk),
        Err(TlsError::HostnameMismatch)
    );

    // 6. Control: tampered signature byte rejected.
    let mut tampered = leaf_der.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(verify_x509_chain_ecdsa_p256(&[&tampered, &inter_ok_der], "example.kashos", now, &root_pk).is_err());

    // 7. Control: off-curve SEC1 public key rejected.
    let mut off_curve = root_pk;
    off_curve[64] ^= 0x01;
    let leaf_parsed = parse_x509(&leaf_der).expect("parse leaf");
    assert_eq!(
        verify_ecdsa_p256_sha256(&off_curve, leaf_parsed.tbs_der, leaf_parsed.signature),
        Err(TlsError::BadPublicKey)
    );

    let _ = run_sh(&format!("rm -rf {dir}"));
}
