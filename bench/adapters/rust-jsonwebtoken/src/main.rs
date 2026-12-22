//! jsonwebtoken (crate) adapter: decode() with Validation built as the crate docs show.
//! Same stdin/stdout contract as bench/adapters/_common/pycommon.py.
//!
//! The crate reads the clock itself (get_current_timestamp), so this program has its own
//! `clock_gettime`, which gives config.now.

use std::io::{self, BufRead, Write};
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicI64, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde_json::{json, Value};

const DETAIL_MAX: usize = 300;

/// from_secret returns DecodingKey in 10.x and Result<DecodingKey> in 12.x.
trait IntoKey {
    fn into_key(self) -> Result<DecodingKey, String>;
}
impl IntoKey for DecodingKey {
    fn into_key(self) -> Result<DecodingKey, String> {
        Ok(self)
    }
}
impl<E: std::fmt::Display> IntoKey for Result<DecodingKey, E> {
    fn into_key(self) -> Result<DecodingKey, String> {
        self.map_err(|e| e.to_string())
    }
}

enum Outcome {
    Accepted(String),
    Rejected(String),
    Error(String),
}

fn emit(id: &Value, o: Outcome) {
    let (outcome, detail) = match o {
        Outcome::Accepted(d) => ("accepted", d),
        Outcome::Rejected(d) => ("rejected", d),
        Outcome::Error(d) => ("error", d),
    };
    let detail: String = detail.chars().take(DETAIL_MAX).collect();
    let line = json!({"id": id, "outcome": outcome, "detail": detail});
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("key_hex is not lowercase hex".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn load_token(case: &Value) -> Result<String, String> {
    if let Some(t) = case.get("token") {
        return t.as_str().map(str::to_owned).ok_or("token is not a string".into());
    }
    let rel = case["token_file"].as_str().ok_or("no token or token_file")?;
    // Large tokens live in LARGE_DIR; run.py mounts --large-dir there and checks token_sha256.
    let root = std::env::var("LARGE_DIR").unwrap_or_else(|_| "/large".into());
    let root = Path::new(&root).canonicalize().map_err(|e| e.to_string())?;
    let p = root.join(rel).canonicalize().map_err(|e| e.to_string())?;
    if !p.starts_with(&root) {
        return Err("token_file outside the large-token directory".into());
    }
    std::fs::read_to_string(p).map_err(|e| e.to_string())
}

/// The case's `config.now`, or `REAL` for the system's own clock.
static NOW: AtomicI64 = AtomicI64::new(REAL);
const REAL: i64 = i64::MIN;

#[repr(C)]
pub struct Timespec {
    seconds: i64,
    nanos: i64,
}

extern "C" {
    fn syscall(number: i64, ...) -> i64;
}

/// Stands in for libc's function, which std's SystemTime::now calls. That is how config.now
/// reaches the crate, whose API has no parameter for it.
#[no_mangle]
pub unsafe extern "C" fn clock_gettime(clock: i32, time: *mut Timespec) -> i32 {
    const CLOCK_REALTIME: i32 = 0;
    const SYS_CLOCK_GETTIME: i64 = if cfg!(target_arch = "aarch64") { 113 } else { 228 };
    let now = NOW.load(Relaxed);
    if clock == CLOCK_REALTIME && now != REAL {
        time.write(Timespec { seconds: now, nanos: 0 });
        return 0;
    }
    syscall(SYS_CLOCK_GETTIME, clock, time) as i32
}

/// Outer Err: adapter problem. Inner Err: the library refused the key (a rejection).
fn import_key(cfg: &Value) -> Result<Result<DecodingKey, String>, String> {
    // Confusion cases: the public JWK text or PEM is handed over, loaded the crate's way.
    if let Some(text) = cfg["public_key_jwk"].as_str().filter(|s| !s.is_empty()) {
        return Ok(serde_json::from_str::<jsonwebtoken::jwk::Jwk>(text)
            .map_err(|e| format!("key import: {e}"))
            .and_then(|jwk| DecodingKey::from_jwk(&jwk).map_err(|e| format!("key import: {e}"))));
    }
    if let Some(pem) = cfg["public_key_pem"].as_str().filter(|s| !s.is_empty()) {
        let b = pem.as_bytes();
        return Ok(DecodingKey::from_rsa_pem(b)
            .or_else(|_| DecodingKey::from_ec_pem(b))
            .or_else(|_| DecodingKey::from_ed_pem(b))
            .map_err(|e| format!("key import: {e}")));
    }
    let secret = hex_decode(cfg["key_hex"].as_str().ok_or("key_hex missing")?)?;
    Ok(DecodingKey::from_secret(&secret).into_key())
}

fn run_case(case: &Value) -> Outcome {
    let cfg = &case["config"];
    let prepared = (|| -> Result<_, String> {
        let token = load_token(case)?;
        let algs = cfg["allowed_algs"]
            .as_array()
            .ok_or("allowed_algs missing")?
            .iter()
            .map(|a| {
                a.as_str()
                    .and_then(|s| Algorithm::from_str(s).ok())
                    .ok_or(format!("unsupported alg in allowed_algs: {a}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let leeway = cfg["leeway"].as_u64().unwrap_or(0);
        let now = cfg["now"].as_i64().ok_or("now missing")?;
        let key = import_key(cfg)?;
        Ok((token, algs, leeway, now, key))
    })();
    let (token, algs, leeway, now, key) = match prepared {
        Ok(p) => p,
        Err(e) => return Outcome::Error(format!("adapter: {e}")),
    };
    NOW.store(now, Relaxed);
    if SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).ok() != Some(now) {
        return Outcome::Error("clock not injectable".into());
    }
    let key = match key {
        Ok(k) => k,
        Err(e) => return Outcome::Rejected(e),
    };
    let mut v = Validation::new(Algorithm::HS256);
    v.algorithms = algs;
    v.leeway = leeway;
    v.validate_nbf = true; // off by default, and the corpus is about verifiers that check it
    // The crate requires exp unless told otherwise, and the case says whether it is required.
    let required: &[&str] = if cfg["require_exp"].as_bool() == Some(true) { &["exp"] } else { &[] };
    v.set_required_spec_claims(required);
    if let Some(iss) = cfg["expected_iss"].as_str() {
        v.set_issuer(&[iss]);
    }
    match cfg["expected_aud"].as_str() {
        Some(aud) => v.set_audience(&[aud]),
        None => v.validate_aud = false, // null = not checked (SCHEMA.md)
    }
    match decode::<Value>(&token, &key, &v) {
        // Value also deserializes arrays and scalars; a JWT Claims Set must be an object.
        Ok(data) if !data.claims.is_object() => Outcome::Rejected("payload not a JSON object".into()),
        Ok(_) => Outcome::Accepted(String::new()),
        Err(e) => Outcome::Rejected(format!("{:?}", e.kind())),
    }
}

/// The crate's way to a key: `JwkSet::find` by the header's kid, then `DecodingKey::from_jwk`. With one key
/// there is nothing to choose.
fn keyset_key(texts: &[&str], token: &str) -> Result<DecodingKey, String> {
    use jsonwebtoken::jwk::{Jwk, JwkSet};
    if let [text] = texts {
        if !serde_json::from_str::<Value>(text).is_ok_and(|v| v.is_object() && v.get("keys").is_none()) {
            return DecodingKey::from_rsa_pem(text.as_bytes()).map_err(|e| format!("PEM: {e}"));
        }
        let jwk: Jwk = serde_json::from_str(text).map_err(|e| format!("JWK: {e}"))?;
        return DecodingKey::from_jwk(&jwk).map_err(|e| format!("JWK: {e}"));
    }
    let keys = texts.iter().map(|t| serde_json::from_str(t)).collect::<Result<Vec<Jwk>, _>>();
    let set = JwkSet { keys: keys.map_err(|e| format!("JWK Set: {e}"))? };
    let header = jsonwebtoken::decode_header(token).map_err(|e| format!("header: {e}"))?;
    let kid = header.kid.ok_or("no kid in the header")?;
    let jwk = set.find(&kid).ok_or("no key with this kid")?;
    DecodingKey::from_jwk(jwk).map_err(|e| format!("JWK: {e}"))
}

/// A case of attacks/keysets.jsonl.
fn run_keyset(case: &Value) -> Outcome {
    let strings = |name: &str| -> Option<Vec<&str>> { case[name].as_array()?.iter().map(Value::as_str).collect() };
    let (Some(texts), Some(algs), Some(now)) = (strings("jwks"), strings("allowed_algs"), case["now"].as_i64()) else {
        return Outcome::Error("adapter: bad case".into());
    };
    NOW.store(now, Relaxed);
    let check = |token: &str| -> Result<(), String> {
        let key = keyset_key(&texts, token)?;
        let mut v = Validation::new(Algorithm::HS256);
        v.algorithms = algs.iter().filter_map(|a| Algorithm::from_str(a).ok()).collect();
        v.leeway = 0;
        v.validate_nbf = true;
        v.validate_aud = false;
        v.set_required_spec_claims::<&str>(&[]);
        decode::<Value>(token, &key, &v).map(|_| ()).map_err(|e| format!("{:?}", e.kind()))
    };
    match check(case["token"].as_str().unwrap_or("")) {
        Err(e) => Outcome::Rejected(e),
        Ok(()) => match case["control_token"].as_str() {
            Some(control) if check(control).is_ok() => Outcome::Accepted("from_jwk; control accepted".into()),
            Some(_) => Outcome::Accepted("from_jwk; control refused".into()),
            None => Outcome::Accepted("from_jwk".into()),
        },
    }
}

fn main() {
    panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let case: Value = match serde_json::from_str(&line) {
            Ok(c) => c,
            Err(e) => {
                emit(&Value::Null, Outcome::Error(format!("adapter: {e}")));
                continue;
            }
        };
        let id = case.get("id").cloned().unwrap_or(Value::Null);
        // A panic inside the library still means the token was not accepted.
        let o = panic::catch_unwind(AssertUnwindSafe(|| {
            if case.get("jwks").is_some() { run_keyset(&case) } else { run_case(&case) }
        }))
            .unwrap_or_else(|_| Outcome::Rejected("panic".into()));
        emit(&id, o);
    }
}
