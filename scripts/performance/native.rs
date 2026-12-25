use serde::Serialize;
use std::process::{Command, Stdio};
use std::time::Instant;

#[derive(Serialize)]
pub struct SecOutput {
    stdout: String,
    stderr: String,
}

// @APP_HELPERS@

mod native_clipboard {
    include!("@NATIVE_SOURCE@");

    pub fn measure(binary: &str, board: &str) -> serde_json::Value {
        let total = std::time::Instant::now();
        let output = std::process::Command::new(binary)
            .args(["get", "perf/EXAMPLE", "--json"])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("CLI launch");
        let process_ms = total.elapsed().as_secs_f64() * 1000.0;
        let trace: Vec<serde_json::Value> = String::from_utf8_lossy(&output.stderr).lines()
            .filter_map(|line| line.strip_prefix("SEC_PROFILE "))
            .map(|line| {
                let (stage, ms) = line.split_once(' ').expect("trace format");
                serde_json::json!({"stage": stage, "ms": ms.parse::<f64>().expect("trace duration")})
            }).collect();
        let parse_started = std::time::Instant::now();
        let mut parse_ms = 0.0;
        let mut clipboard_ms = 0.0;
        let result = copy_output(output, |value| {
            assert_eq!(value, "synthetic-clipboard-measurement");
            parse_ms = parse_started.elapsed().as_secs_f64() * 1000.0;
            let start = std::time::Instant::now();
            let pasteboard = NSPasteboard::pasteboardWithName(&NSString::from_str(board));
            let result = write_concealed(&pasteboard, value);
            clipboard_ms = start.elapsed().as_secs_f64() * 1000.0;
            result
        })
        .expect("native copy");
        let wall_ms = total.elapsed().as_secs_f64() * 1000.0;
        assert!(!result.stdout.contains("synthetic-clipboard-measurement"));
        let pasteboard = NSPasteboard::pasteboardWithName(&NSString::from_str(board));
        assert_eq!(
            pasteboard
                .stringForType(unsafe { NSPasteboardTypeString })
                .unwrap()
                .to_string(),
            "synthetic-clipboard-measurement"
        );
        assert!(pasteboard
            .dataForType(&NSString::from_str(CONCEALED))
            .is_some());
        serde_json::json!({"wall_ms": wall_ms, "cli_process_ms": process_ms,
            "json_parse_ms": parse_ms, "clipboard_ms": clipboard_ms,
            "rust_other_ms": wall_ms-process_ms-parse_ms-clipboard_ms, "trace": trace})
    }

    pub fn clear(board: &str) {
        NSPasteboard::pasteboardWithName(&NSString::from_str(board)).clearContents();
    }
}

fn old(binary: &str) -> serde_json::Value {
    let start = Instant::now();
    let output = Command::new(binary)
        .args(["get", "perf/EXAMPLE", "--clip"])
        .stdin(Stdio::null())
        .output()
        .expect("CLI launch");
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    assert!(output.status.success(), "old clipboard failed");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-clipboard-measurement"));
    serde_json::json!({"wall_ms": ms})
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (binary, board, mode) = (&args[1], &args[2], &args[3]);
    let samples: usize = args[4].parse().unwrap();
    assert!(board.starts_with("org.kaidstor.sec.perf."));
    assert!(std::env::var("SEC_STORE")
        .unwrap()
        .contains("sec-performance-"));
    for _ in 0..5 {
        native_clipboard::measure(binary, board);
        if mode == "paired" {
            old(binary);
        }
    }
    let mut native = Vec::new();
    let mut cli = Vec::new();
    for i in 0..samples {
        if mode == "paired" && i % 2 == 0 {
            cli.push(old(binary));
        }
        native.push(native_clipboard::measure(binary, board));
        if mode == "paired" && i % 2 == 1 {
            cli.push(old(binary));
        }
    }
    native_clipboard::clear(board);
    println!(
        "{}",
        serde_json::json!({"native": native, "cli_clipboard": cli})
    );
}
