//! Reads each token with jsonwebtoken into serde_json::Value: HS256, exp checked, no aud/iss.
//! Prints each claim as '<Rust type> <value>'.
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

fn esc(s: &str) -> String {
    let mut out = String::new();
    for c in serde_json::to_string(s).unwrap().chars() {
        if (c as u32) < 0x7f {
            out.push(c);
        } else {
            let mut buf = [0u16; 2];
            for u in c.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{:04x}", u));
            }
        }
    }
    out
}

fn show(v: &Value) -> String {
    match v {
        Value::String(s) => format!("String {}", esc(s)),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                format!("u64 {u}")
            } else if let Some(i) = n.as_i64() {
                format!("i64 {i}")
            } else {
                format!("f64 {:?}", n.as_f64().unwrap())
            }
        }
        other => format!("Value {other}"),
    }
}

fn main() {
    let key = DecodingKey::from_secret(b"provenjwt semantic pilot key 001").unwrap(); // a Result from 12.0 on
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_aud = false;
    let tokens: BTreeMap<String, String> =
        serde_json::from_slice(&std::fs::read("/s/tokens.json").unwrap()).unwrap();
    let mut res = Map::new();
    for (name, t) in tokens {
        let v = match decode::<Value>(&t, &key, &validation) {
            Ok(d) => {
                let mut m = Map::new();
                for k in ["role", "uid", "exp"] {
                    let s = d.claims.get(k).map(show).unwrap_or_else(|| "-".into());
                    m.insert(k.into(), Value::String(s));
                }
                Value::Object(m)
            }
            Err(e) => Value::String(format!("reject: {:?}", e.kind())),
        };
        res.insert(name, v);
    }
    println!("{}", Value::Object(res));
}
