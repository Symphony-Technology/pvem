// Fixture-only equivalent of the Node projection in pvem_dashboard.py.
use serde_json::{json, Value};
use std::{env, fs, hint::black_box, time::Instant};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

fn project(input: &[u8]) -> Vec<u8> {
    let sample: Value = serde_json::from_slice(input).unwrap();
    let now = OffsetDateTime::parse(sample["now"].as_str().unwrap(), &Rfc3339).unwrap();
    let mut out = Vec::new();
    for row in sample["members"].as_array().unwrap() {
        let data = &row["status"];
        let age = data["ts"]
            .as_str()
            .and_then(|v| OffsetDateTime::parse(v, &Rfc3339).ok())
            .map(|v| (now - v).whole_seconds());
        let mut failed = Vec::new();
        let mut invalid = false;
        if let Some(checks) = data.get("checks") {
            if let Some(items) = checks.as_object() {
                for (name, check) in items {
                    if !check.is_object() {
                        invalid = true;
                        failed.clear();
                        break;
                    }
                    if check["ok"] != true {
                        failed.push(name);
                    }
                }
            } else {
                invalid = true;
            }
        }
        failed.sort_unstable();
        let health = if row["online"] == false {
            "OFFLINE"
        } else if data.as_object().unwrap().is_empty() {
            "MISSING"
        } else if invalid
            || data.get("error").is_some()
            || data["node"] != row["name"]
            || age.is_none_or(|a| a < -5)
        {
            "INVALID"
        } else if data["simulated"] == true {
            "SIMULATED"
        } else if age.is_some_and(|a| a >= 120) {
            "STALE"
        } else if !failed.is_empty()
            || row["step"] == "failed"
            || data["errors"].as_array().is_some_and(|e| !e.is_empty())
            || matches!(
                data["ai_setup"]["state"].as_str(),
                Some("failed" | "blocked")
            )
        {
            "ALERT"
        } else {
            "LIVE"
        };
        let signed = matches!(health, "ALERT" | "LIVE") && data["signed_manifest"] == true;
        out.push(json!([row["name"], health, signed, failed]));
    }
    serde_json::to_vec(&out).unwrap()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let bytes = fs::read(&args[1]).unwrap();
    let count: u32 = args[2].parse().unwrap();
    let result = project(&bytes);
    let start = Instant::now();
    for _ in 0..count {
        black_box(project(black_box(&bytes)));
    }
    println!("{}", start.elapsed().as_nanos());
    println!("{}", String::from_utf8(result).unwrap());
}
