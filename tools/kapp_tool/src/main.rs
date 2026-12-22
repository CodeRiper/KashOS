use ed25519_dalek::{Signer, SigningKey};
use kash_kapp::{canonical_signing_msg, parse_manifest_json, verify_kapp_bundle, KAPP_MAGIC, KAPP_ROOT_PUBKEY};
use sha2::{Digest, Sha256};
use std::{env, fs, process};

fn hex_lower(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &byte in b {
        s.push_str(&format!("{:02x}", byte));
    }
    s
}

fn json_array(items: &[&str]) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| format!("\"{}\"", s))
        .collect();
    format!("[{}]", quoted.join(", "))
}

fn load_or_create_seed(path: &str) -> [u8; 32] {
    if let Ok(bytes) = fs::read(path) {
        if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return arr;
        }
    }
    // Derive initial offline signing seed cleanly from OS entropy or create new file
    let mut seed = [0u8; 32];
    let mut h = Sha256::new();
    h.update(b"kashos-offline-kapp-builder-seed-v2");
    h.update(&std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_le_bytes());
    seed.copy_from_slice(&h.finalize());
    fs::write(path, &seed).expect("write seed");
    seed
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: kapp-tool <gen-key|pack|verify> ...");
        process::exit(2);
    }
    match args[1].as_str() {
        "gen-key" => {
            let seed_path = &args[2];
            let seed = load_or_create_seed(seed_path);
            let sk = SigningKey::from_bytes(&seed);
            let vk = sk.verifying_key();
            let b = vk.to_bytes();
            print!("[");
            for (i, byte) in b.iter().enumerate() {
                if i > 0 { print!(", "); }
                print!("0x{:02x}", byte);
            }
            println!("]");
        }
        "pack" => {
            // kapp-tool pack <seed_path> <app_id> <version> <entry> <quota_kib> <cpu_share> <req_csv> <opt_csv> <elf_path> <out_path> [--unsigned]
            if args.len() < 12 {
                eprintln!("pack needs 10 args");
                process::exit(2);
            }
            let seed_path = &args[2];
            let app_id = &args[3];
            let version = &args[4];
            let entry = &args[5];
            let quota: u32 = args[6].parse().expect("quota");
            let cpu: u16 = args[7].parse().expect("cpu");
            let req_csv = &args[8];
            let opt_csv = &args[9];
            let elf_path = &args[10];
            let out_path = &args[11];
            let unsigned = args.get(12).map(|s| s == "--unsigned").unwrap_or(false);

            let elf_bytes = fs::read(elf_path).expect("read elf");
            let mut h = Sha256::new();
            h.update(&elf_bytes);
            let sha_raw: [u8; 32] = h.finalize().into();
            let sha_hex = hex_lower(&sha_raw);

            let req_vec: Vec<&str> = req_csv.split(',').collect();
            let opt_vec: Vec<&str> = opt_csv.split(',').collect();
            let req_json = json_array(&req_vec);
            let opt_json = json_array(&opt_vec);

            let pre_json = format!(
                "{{\n  \"app_id\": \"{}\",\n  \"version\": \"{}\",\n  \"entry\": \"{}\",\n  \"mem_quota_kib\": {},\n  \"cpu_share\": {},\n  \"permissions_requested\": {},\n  \"permissions_optional\": {},\n  \"sha256\": \"{}\",\n  \"signature\": \"unsigned\"\n}}",
                app_id, version, entry, quota, cpu, req_json, opt_json, sha_hex
            );
            let sig_str = if unsigned {
                String::from("unsigned")
            } else {
                let seed = load_or_create_seed(seed_path);
                let sk = SigningKey::from_bytes(&seed);
                let m = parse_manifest_json(&pre_json).expect("manifest");
                let msg = canonical_signing_msg(&m, &sha_raw);
                let sig = sk.sign(&msg);
                format!("ed25519:{}", hex_lower(&sig.to_bytes()))
            };

            let manifest_json = format!(
                "{{\n  \"app_id\": \"{}\",\n  \"version\": \"{}\",\n  \"entry\": \"{}\",\n  \"mem_quota_kib\": {},\n  \"cpu_share\": {},\n  \"permissions_requested\": {},\n  \"permissions_optional\": {},\n  \"sha256\": \"{}\",\n  \"signature\": \"{}\"\n}}",
                app_id, version, entry, quota, cpu, req_json, opt_json, sha_hex, sig_str
            );
            let mb = manifest_json.as_bytes();
            let mut out = Vec::with_capacity(14 + mb.len() + elf_bytes.len());
            out.extend_from_slice(&KAPP_MAGIC);
            out.extend_from_slice(&(mb.len() as u32).to_le_bytes());
            out.extend_from_slice(&(elf_bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(mb);
            out.extend_from_slice(&elf_bytes);
            if let Some(parent) = std::path::Path::new(out_path).parent() {
                fs::create_dir_all(parent).ok();
            }
            let tmp_path = format!("{}.tmp.{}", out_path, std::process::id());
            fs::write(&tmp_path, &out).expect("write temp kapp");
            let mut renamed = false;
            for _ in 0..8 {
                let _ = fs::remove_file(out_path);
                if fs::rename(&tmp_path, out_path).is_ok() {
                    renamed = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            if !renamed {
                let _ = fs::remove_file(&tmp_path);
                fs::write(out_path, &out).expect("write kapp");
            }
            println!("Packed {} ({} bytes, signed={})", out_path, out.len(), !unsigned);
        }
        "verify" => {
            let kapp_path = &args[2];
            let dev_mode = args.get(3).map(|s| s == "--dev-mode").unwrap_or(false);
            let data = fs::read(kapp_path).expect("read kapp");
            match verify_kapp_bundle(&data, &KAPP_ROOT_PUBKEY, dev_mode) {
                Ok(v) => println!(
                    "VERIFIED app_id={} ver={} elf={}B unsigned_dev={}",
                    v.manifest.app_id, v.manifest.version, v.elf_bytes.len(), v.unsigned_dev_mode
                ),
                Err(e) => {
                    eprintln!("REFUSED: {:?}", e);
                    process::exit(1);
                }
            }
        }
        _ => process::exit(2),
    }
}
