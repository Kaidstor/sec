use std::time::Duration;

use objc2::rc::autoreleasepool;
use objc2::runtime::ProtocolObject;
use objc2_app_kit::{NSPasteboard, NSPasteboardItem, NSPasteboardTypeString};
use objc2_foundation::{NSArray, NSString};

use super::worker::RawOutput;
use super::{format_error, SecOutput};

const CONCEALED: &str = "org.nspasteboard.ConcealedType";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ClipAction<'a> {
    Get {
        reference: &'a str,
        clear_after: Option<&'a str>,
    },
    Otp {
        reference: &'a str,
    },
}

pub(super) fn clip_action(args: &[String], has_stdin: bool) -> Option<ClipAction<'_>> {
    if has_stdin {
        return None;
    }
    let is_ref = |s: &str| !s.is_empty() && !s.starts_with('-');
    let strs: Vec<&str> = args.iter().map(String::as_str).collect();
    match strs.as_slice() {
        ["get", reference, "--clip"] if is_ref(reference) => Some(ClipAction::Get {
            reference,
            clear_after: None,
        }),
        ["get", reference, "--clip", "--clear-after", duration]
        | ["get", reference, "--clear-after", duration, "--clip"]
            if is_ref(reference) =>
        {
            Some(ClipAction::Get {
                reference,
                clear_after: Some(duration),
            })
        }
        ["get", reference, "--clip", flag] if is_ref(reference) => {
            flag.strip_prefix("--clear-after=").map(|duration| ClipAction::Get {
                reference,
                clear_after: Some(duration),
            })
        }
        ["otp", reference, "--clip"] if is_ref(reference) => Some(ClipAction::Otp { reference }),
        _ => None,
    }
}

pub(super) fn run_clip(
    action: ClipAction<'_>,
    run: impl FnOnce(&[String]) -> Result<RawOutput, String>,
) -> Result<SecOutput, String> {
    match action {
        ClipAction::Get {
            reference,
            clear_after,
        } => {
            let delay = clear_after.map(parse_duration).transpose()?;
            let cmd = vec!["get".into(), reference.into(), "--json".into()];
            let raw = run(&cmd)?;
            copy_get_output(
                raw,
                clear_after.zip(delay),
                |value| write_concealed(&NSPasteboard::generalPasteboard(), value),
                schedule_clipboard_clear,
            )
        }
        ClipAction::Otp { reference } => {
            let cmd = vec!["otp".into(), reference.into(), "--json".into()];
            let raw = run(&cmd)?;
            copy_otp_output(raw, |code| {
                write_concealed(&NSPasteboard::generalPasteboard(), code)
            })
        }
    }
}

fn parse_json_data<'a>(
    response: &'a serde_json::Value,
    expected_command: &str,
) -> Result<&'a serde_json::Value, String> {
    if response.get("v").is_some() {
        if response["v"] != 1
            || response["command"] != expected_command
            || response["exit"] != 0
            || !response["error"].is_null()
        {
            return Err("sec вернул ошибку или неподдерживаемый ответ при копировании".into());
        }
        Ok(&response["data"])
    } else {
        Ok(response)
    }
}

fn copy_get_output(
    raw: RawOutput,
    clear_after: Option<(&str, Duration)>,
    write: impl FnOnce(&str) -> Result<isize, String>,
    schedule_clear: impl FnOnce(Duration, isize),
) -> Result<SecOutput, String> {
    if raw.exit_code != 0 {
        return Err(format_error(raw.exit_code, &raw.stdout, &raw.stderr));
    }
    let response: serde_json::Value = serde_json::from_str(&raw.stdout)
        .map_err(|_| "sec вернул некорректный JSON при копировании".to_string())?;
    let data = parse_json_data(&response, "get")?;
    let value = data["value"]
        .as_str()
        .ok_or_else(|| "в ответе sec отсутствует текстовое значение".to_string())?;
    let change_count = write(value)?;
    let stdout = match clear_after {
        Some((label, delay)) => {
            if !value.is_empty() {
                schedule_clear(delay, change_count);
            }
            format!(
                "скопировано в буфер обмена (значение не показано); очистится через {label}, если не перезапишешь\n"
            )
        }
        None => "скопировано в буфер обмена (значение не показано)\n".into(),
    };
    Ok(SecOutput {
        stdout,
        stderr: raw.stderr,
        gen: None,
        unchanged: false,
    })
}

fn copy_otp_output(
    raw: RawOutput,
    write: impl FnOnce(&str) -> Result<isize, String>,
) -> Result<SecOutput, String> {
    if raw.exit_code != 0 {
        return Err(format_error(raw.exit_code, &raw.stdout, &raw.stderr));
    }
    let response: serde_json::Value = serde_json::from_str(&raw.stdout)
        .map_err(|_| "sec вернул некорректный JSON при копировании".to_string())?;
    let data = parse_json_data(&response, "otp")?;
    let code = data["code"]
        .as_str()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| "в ответе sec отсутствует OTP-код".to_string())?;
    write(code)?;
    let stdout = if data["hotp"].as_bool() == Some(true) {
        match data["counter"].as_u64() {
            Some(counter) => format!(
                "HOTP-код в буфере обмена (счётчик {counter} использован, код одноразовый)\n"
            ),
            None => "HOTP-код в буфере обмена (код одноразовый)\n".into(),
        }
    } else {
        match data["remaining"].as_u64() {
            Some(remain) => format!("код в буфере обмена (действителен ещё {remain} с)\n"),
            None => "код в буфере обмена\n".into(),
        }
    };
    Ok(SecOutput {
        stdout,
        stderr: raw.stderr,
        gen: None,
        unchanged: false,
    })
}

fn parse_duration(raw: &str) -> Result<Duration, String> {
    let invalid = || format!("--clear-after: некорректный интервал {raw:?}");
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return Err(invalid());
    }

    if let Some(last) = s.chars().last() {
        let day_or_week_secs: Option<u64> = match last {
            'd' | 'D' => Some(86_400),
            'w' | 'W' => Some(604_800),
            _ => None,
        };
        if let Some(mult) = day_or_week_secs {
            let n: u64 = s[..s.len() - 1].trim().parse().map_err(|_| invalid())?;
            if n == 0 {
                return Err(invalid());
            }
            let secs = n.checked_mul(mult).ok_or_else(invalid)?;
            return Ok(Duration::from_secs(secs));
        }
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ns: u128 = 0;

    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let int_str = &s[num_start..i];
        let mut frac_str = "";
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            let frac_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            frac_str = &s[frac_start..i];
        }
        if int_str.is_empty() && frac_str.is_empty() {
            return Err(invalid());
        }

        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let unit_ns: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return Err(invalid()),
        };

        let int_val: u128 = if int_str.is_empty() {
            0
        } else {
            int_str.parse().map_err(|_| invalid())?
        };
        let mut seg_ns = int_val.checked_mul(unit_ns).ok_or_else(invalid)?;

        if !frac_str.is_empty() {
            let trimmed = &frac_str[..frac_str.len().min(9)];
            let frac_val: u128 = trimmed.parse().map_err(|_| invalid())?;
            let scale = 10u128.pow(trimmed.len() as u32);
            let frac_ns = frac_val
                .checked_mul(unit_ns)
                .ok_or_else(invalid)?
                / scale;
            seg_ns = seg_ns.checked_add(frac_ns).ok_or_else(invalid)?;
        }

        total_ns = total_ns.checked_add(seg_ns).ok_or_else(invalid)?;
    }

    if total_ns == 0 {
        return Err(invalid());
    }
    let secs = u64::try_from(total_ns / 1_000_000_000).map_err(|_| invalid())?;
    let subsec_nanos = (total_ns % 1_000_000_000) as u32;
    Ok(Duration::new(secs, subsec_nanos))
}

fn write_concealed(pasteboard: &NSPasteboard, value: &str) -> Result<isize, String> {
    autoreleasepool(|_| {
        if value.is_empty() {
            return Ok(pasteboard.clearContents());
        }
        let item = NSPasteboardItem::new();
        let text_type = unsafe { NSPasteboardTypeString };
        // Тип защиты должен попасть в тот же item до публикации: менеджер
        // истории может прочитать буфер сразу после writeObjects.
        if !item.setString_forType(&NSString::from_str(value), text_type)
            || !item.setString_forType(&NSString::from_str(""), &NSString::from_str(CONCEALED))
        {
            return Err("не удалось подготовить защищённую запись буфера обмена".into());
        }
        let items = NSArray::from_retained_slice(&[ProtocolObject::from_retained(item)]);
        pasteboard.clearContents();
        if !pasteboard.writeObjects(&items) {
            return Err("не удалось записать буфер обмена".into());
        }
        Ok(pasteboard.changeCount())
    })
}

fn schedule_clipboard_clear(delay: Duration, expected_change_count: isize) {
    let _ = std::thread::Builder::new()
        .name("sec-clip-clear".into())
        .spawn(move || {
            std::thread::sleep(delay);
            clear_if_unchanged(&NSPasteboard::generalPasteboard(), expected_change_count);
        });
}

fn clear_if_unchanged(pasteboard: &NSPasteboard, expected_change_count: isize) -> bool {
    autoreleasepool(|_| {
        if pasteboard.changeCount() == expected_change_count {
            pasteboard.clearContents();
            true
        } else {
            false
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use objc2::rc::Retained;
    use std::path::Path;
    use std::process::Command;

    struct TestBoard(Retained<NSPasteboard>);

    impl TestBoard {
        fn new() -> Self {
            Self(NSPasteboard::pasteboardWithUniqueName())
        }
    }

    impl Drop for TestBoard {
        fn drop(&mut self) {
            self.0.clearContents();
        }
    }

    fn raw(stdout: &str, stderr: &str, exit_code: i32) -> RawOutput {
        RawOutput {
            exit_code,
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
            gen: 0,
            unchanged: false,
        }
    }

    #[test]
    fn matches_supported_clip_flows_and_leaves_others_to_cli() {
        let plain = ["get", "app/K", "--clip"].map(String::from);
        assert_eq!(
            clip_action(&plain, false),
            Some(ClipAction::Get {
                reference: "app/K",
                clear_after: None,
            })
        );
        assert_eq!(clip_action(&plain, true), None);

        let clear = ["get", "app/K", "--clip", "--clear-after", "60s"].map(String::from);
        assert_eq!(
            clip_action(&clear, false),
            Some(ClipAction::Get {
                reference: "app/K",
                clear_after: Some("60s"),
            })
        );
        assert_eq!(clip_action(&clear, true), None);

        let clear_eq = ["get", "app/K", "--clip", "--clear-after=60s"].map(String::from);
        assert_eq!(
            clip_action(&clear_eq, false),
            Some(ClipAction::Get {
                reference: "app/K",
                clear_after: Some("60s"),
            })
        );

        let otp = ["otp", "app/TOTP", "--clip"].map(String::from);
        assert_eq!(
            clip_action(&otp, false),
            Some(ClipAction::Otp {
                reference: "app/TOTP",
            })
        );
        assert_eq!(clip_action(&otp, true), None);

        for args in [
            vec!["get", "app/K", "--clip", "--once"],
            vec!["get", "app/K", "--clip", "--prev", "1"],
            vec!["get", "app/K", "--json"],
            vec!["get", "--flag", "--clip"],
            vec!["otp", "app/TOTP", "--json"],
            vec!["otp", "app/TOTP", "--clip", "--extra"],
        ] {
            assert_eq!(
                clip_action(
                    &args.into_iter().map(String::from).collect::<Vec<_>>(),
                    false
                ),
                None
            );
        }
    }

    #[test]
    fn copies_exact_value_without_returning_it_to_javascript() {
        for value in ["synthetic-秘密\n\n", "", "embedded\0synthetic"] {
            for response in [
                serde_json::json!({"value": value}),
                serde_json::json!({"v":1,"command":"get","exit":0,"data":{"value":value},"error":null}),
            ] {
                let mut copied = false;
                let result = copy_get_output(
                    raw(&response.to_string(), "", 0),
                    None,
                    |actual| {
                        assert_eq!(actual, value);
                        copied = true;
                        Ok(42)
                    },
                    |_, _| panic!("unexpected clear timer"),
                )
                .unwrap();
                assert!(copied);
                assert_eq!(
                    result.stdout,
                    "скопировано в буфер обмена (значение не показано)\n"
                );
                assert!(result.stderr.is_empty());
            }
        }
    }

    #[test]
    fn copies_with_clear_after_and_schedules_matching_change_count() {
        let mut scheduled = None;
        let response = serde_json::json!({
            "v": 1,
            "command": "get",
            "exit": 0,
            "data": { "value": "synthetic-secret-clear" },
            "error": null
        });
        let result = copy_get_output(
            raw(&response.to_string(), "", 0),
            Some(("60s", Duration::from_secs(60))),
            |actual| {
                assert_eq!(actual, "synthetic-secret-clear");
                Ok(77)
            },
            |delay, count| scheduled = Some((delay, count)),
        )
        .unwrap();
        assert_eq!(scheduled, Some((Duration::from_secs(60), 77)));
        assert!(!result.stdout.contains("synthetic-secret-clear"));
        assert_eq!(
            result.stdout,
            "скопировано в буфер обмена (значение не показано); очистится через 60s, если не перезапишешь\n"
        );
    }

    #[test]
    fn copies_otp_code_without_returning_it_to_javascript() {
        for (response, expected_stdout) in [
            (
                serde_json::json!({
                    "v": 1,
                    "command": "otp",
                    "exit": 0,
                    "data": { "ref": "app/TOTP", "code": "482910", "remaining": 19 },
                    "error": null
                }),
                "код в буфере обмена (действителен ещё 19 с)\n",
            ),
            (
                serde_json::json!({ "ref": "app/TOTP", "code": "482910", "remaining": 5 }),
                "код в буфере обмена (действителен ещё 5 с)\n",
            ),
            (
                serde_json::json!({
                    "v": 1,
                    "command": "otp",
                    "exit": 0,
                    "data": { "ref": "app/HOTP", "hotp": true, "counter": 3, "code": "482910" },
                    "error": null
                }),
                "HOTP-код в буфере обмена (счётчик 3 использован, код одноразовый)\n",
            ),
        ] {
            let mut copied = None;
            let result = copy_otp_output(raw(&response.to_string(), "", 0), |code| {
                copied = Some(code.to_string());
                Ok(1)
            })
            .unwrap();
            assert_eq!(copied.as_deref(), Some("482910"));
            assert_eq!(result.stdout, expected_stdout);
            assert!(!result.stdout.contains("482910"));
            assert!(result.stderr.is_empty());
        }
    }

    #[test]
    fn invalid_responses_never_reach_clipboard_or_error_text() {
        for response in [
            "synthetic-private-value-not-json",
            r#"{"value":null,"extra":"synthetic-private-value"}"#,
            r#"{"v":2,"command":"get","exit":0,"data":{"value":"synthetic-private-value"},"error":null}"#,
            r#"{"v":1,"command":"get","exit":2,"data":{"value":"synthetic-private-value"},"error":null}"#,
            r#"{"v":1,"command":"get","exit":0,"data":{},"error":null}"#,
        ] {
            let error = copy_get_output(
                raw(response, "", 0),
                None,
                |_| panic!("unexpected clipboard write"),
                |_, _| panic!("unexpected clear timer"),
            )
            .err()
            .unwrap();
            assert!(!error.contains("synthetic-private-value"));
        }

        for response in [
            "synthetic-otp-999888-not-json",
            r#"{"code":"","extra":"synthetic-otp-999888"}"#,
            r#"{"v":1,"command":"get","exit":0,"data":{"code":"synthetic-otp-999888"},"error":null}"#,
            r#"{"v":1,"command":"otp","exit":0,"data":{},"error":null}"#,
        ] {
            let error = copy_otp_output(raw(response, "", 0), |_| {
                panic!("unexpected clipboard write")
            })
            .err()
            .unwrap();
            assert!(!error.contains("synthetic-otp-999888"));
        }

        let error = copy_get_output(
            raw("synthetic-private-value", "sec: not found", 3),
            None,
            |_| panic!("unexpected clipboard write"),
            |_, _| panic!("unexpected clear timer"),
        )
        .err()
        .unwrap();
        assert_eq!(error, "not found");

        let error = copy_get_output(
            raw(
                r#"{"v":1,"command":"get","exit":3,"data":null,"error":{"message":"missing key"}}"#,
                "",
                3,
            ),
            None,
            |_| panic!("unexpected clipboard write"),
            |_, _| panic!("unexpected clear timer"),
        )
        .err()
        .unwrap();
        assert_eq!(error, "missing key");
    }

    #[test]
    fn clipboard_failure_is_returned() {
        let error = copy_get_output(
            raw(r#"{"value":"synthetic-private-value"}"#, "", 0),
            None,
            |_| Err("clipboard failed".into()),
            |_, _| panic!("unexpected clear timer"),
        )
        .err()
        .unwrap();
        assert_eq!(error, "clipboard failed");
    }

    #[test]
    fn parses_cli_durations_and_rejects_invalid_ones() {
        assert_eq!(parse_duration("60s").unwrap(), Duration::from_secs(60));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_duration("1m30s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("1.5m").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86_400));
        assert_eq!(parse_duration("1W").unwrap(), Duration::from_secs(604_800));
        assert_eq!(parse_duration(" 15s ").unwrap(), Duration::from_secs(15));

        for bad in ["", "   ", "0s", "0d", "-10s", "60", "abc", "10x", "s", "60sfoo"] {
            assert!(parse_duration(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn run_clip_rejects_invalid_clear_after_before_invoking_runner() {
        let err = run_clip(
            ClipAction::Get {
                reference: "app/K",
                clear_after: Some("0s"),
            },
            |_| panic!("runner must not be called for invalid duration"),
        )
        .err()
        .unwrap();
        assert!(err.contains("--clear-after"));
    }

    #[test]
    fn named_pasteboard_contains_text_and_concealed_marker() {
        let board = TestBoard::new();
        for value in ["synthetic-秘密\n\n", "embedded\0synthetic"] {
            write_concealed(&board.0, value).unwrap();
            assert_eq!(
                board
                    .0
                    .stringForType(unsafe { NSPasteboardTypeString })
                    .unwrap()
                    .to_string(),
                value
            );
            assert!(board
                .0
                .dataForType(&NSString::from_str(CONCEALED))
                .is_some());
            assert_eq!(board.0.pasteboardItems().unwrap().len(), 1);
        }
        write_concealed(&board.0, "").unwrap();
        assert!(board
            .0
            .stringForType(unsafe { NSPasteboardTypeString })
            .is_none());
    }

    #[test]
    fn clear_if_unchanged_respects_pasteboard_change_count() {
        let board = TestBoard::new();
        let count = write_concealed(&board.0, "secret-1").unwrap();
        assert!(clear_if_unchanged(&board.0, count));
        assert!(board
            .0
            .stringForType(unsafe { NSPasteboardTypeString })
            .is_none());

        let count1 = write_concealed(&board.0, "secret-1").unwrap();
        let _count2 = write_concealed(&board.0, "newer-user-copy").unwrap();
        assert!(!clear_if_unchanged(&board.0, count1));
        assert_eq!(
            board
                .0
                .stringForType(unsafe { NSPasteboardTypeString })
                .unwrap()
                .to_string(),
            "newer-user-copy"
        );
    }

    #[test]
    #[ignore = "requires an isolated synthetic CLI fixture"]
    fn benchmark_native_against_cli_clipboard() {
        use std::time::Instant;

        let binary = std::env::var("SEC_NATIVE_BENCH_CLI").unwrap();
        let name = std::env::var("SEC_NATIVE_BENCH_BOARD").unwrap();
        assert!(name.starts_with("org.kaidstor.sec.perf."));
        let store = std::env::var("SEC_STORE").unwrap();
        assert!(Path::new(&store)
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("sec-native-copy-"));
        assert_eq!(std::env::var("SEC_KEY").unwrap().len(), 64);
        let board = TestBoard(NSPasteboard::pasteboardWithName(&NSString::from_str(&name)));
        let mut cli = Vec::new();
        let mut native = Vec::new();
        for _ in 0..11 {
            let start = Instant::now();
            let old = Command::new(&binary)
                .args(["get", "perf/EXAMPLE", "--clip"])
                .output()
                .unwrap();
            assert!(old.status.success());
            cli.push(start.elapsed().as_secs_f64() * 1000.0);

            let start = Instant::now();
            let output = Command::new(&binary)
                .args(["get", "perf/EXAMPLE", "--json"])
                .output()
                .unwrap();
            let raw_out = RawOutput {
                exit_code: output.status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                gen: 0,
                unchanged: false,
            };
            let result = copy_get_output(
                raw_out,
                None,
                |value| write_concealed(&board.0, value),
                |_, _| {},
            )
            .unwrap();
            native.push(start.elapsed().as_secs_f64() * 1000.0);
            assert!(!result.stdout.contains("synthetic-clipboard-measurement"));
            assert_eq!(
                board
                    .0
                    .stringForType(unsafe { NSPasteboardTypeString })
                    .unwrap()
                    .to_string(),
                "synthetic-clipboard-measurement"
            );
            assert!(board
                .0
                .dataForType(&NSString::from_str(CONCEALED))
                .is_some());
        }
        cli.sort_by(f64::total_cmp);
        native.sort_by(f64::total_cmp);
        println!(
            "native-copy-benchmark: {}",
            serde_json::json!({"samples":11,"cli_p50_ms":cli[5],"native_p50_ms":native[5],"cli_p95_ms":cli[10],"native_p95_ms":native[10]})
        );
        assert!(
            native[5] < cli[5] * 0.7,
            "native path did not improve clipboard latency"
        );
    }
}
