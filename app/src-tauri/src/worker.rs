use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub gen: u64,
    pub unchanged: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WorkerAttempt {
    Output(RawOutput),
    Fallback,
    BinaryNotFound,
}

#[derive(Serialize)]
struct WorkerRequest<'a> {
    id: u64,
    args: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    stdin: Option<&'a str>,
    #[serde(rename = "hasStdin", skip_serializing_if = "std::ops::Not::not")]
    has_stdin: bool,
    #[serde(rename = "sinceGen", skip_serializing_if = "Option::is_none")]
    since_gen: Option<u64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    compact: bool,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
struct WorkerResponse {
    id: u64,
    #[serde(default)]
    fallback: bool,
    #[serde(default)]
    exit: i32,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    gen: u64,
    #[serde(default)]
    unchanged: bool,
}

pub fn is_worker_eligible(args: &[String], has_stdin: bool) -> bool {
    let is_target = |s: &str| !s.is_empty() && !s.starts_with('-');
    let strs: Vec<&str> = args.iter().map(String::as_str).collect();
    if has_stdin {
        return match strs.as_slice() {
            ["set", reference, rest @ ..] if is_target(reference) => !rest.iter().any(|a| {
                *a == "--from-file"
                    || *a == "-from-file"
                    || a.starts_with("--from-file=")
                    || *a == "--clipboard"
                    || *a == "-clipboard"
                    || *a == "--clear"
                    || *a == "-clear"
                    || *a == "-h"
                    || *a == "--help"
            }),
            _ => false,
        };
    }
    match strs.as_slice() {
        ["ls", "--json"] => true,
        ["ls", proj, "--json"] if is_target(proj) => true,
        ["version", "--json"] => true,
        ["get", reference, "--json"]
        | ["get", reference, "--peek"]
        | ["get", reference, "--fingerprint"]
            if is_target(reference) =>
        {
            true
        }
        ["get", reference, "--prev", n, "--json"]
            if is_target(reference) && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) =>
        {
            true
        }
        ["otp", reference, "--json"] if is_target(reference) => true,
        ["history", reference, "--json"] if is_target(reference) => true,
        ["gen", reference, rest @ ..] if is_target(reference) => {
            !rest.iter().any(|a| *a == "-h" || *a == "--help")
        }
        ["meta", reference, rest @ ..] if is_target(reference) && !rest.is_empty() => {
            !rest.iter().any(|a| *a == "-h" || *a == "--help")
        }
        ["rm", reference] if is_target(reference) => true,
        ["undo", reference] | ["redo", reference] if is_target(reference) => true,
        _ => false,
    }
}

struct WorkerProcess {
    bin: PathBuf,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    child: Child,
    served_any: bool,
}

impl WorkerProcess {
    fn spawn(bin: &Path) -> Result<Self, std::io::Error> {
        let mut child = Command::new(bin)
            .arg("__worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // Null stderr avoids pipe-buffer deadlocks on a long-lived child.
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("worker stdout unavailable"))?;
        Ok(Self {
            bin: bin.to_path_buf(),
            stdin,
            stdout: BufReader::new(stdout),
            child,
            served_any: false,
        })
    }

    fn call(
        &mut self,
        id: u64,
        args: &[String],
        stdin: Option<&str>,
        since_gen: Option<u64>,
    ) -> Option<WorkerResponse> {
        let stdin_pipe = self.stdin.as_mut()?;
        let payload = serde_json::to_string(&WorkerRequest {
            id,
            args,
            stdin,
            has_stdin: stdin.is_some(),
            since_gen,
            compact: true,
        })
        .ok()?;
        stdin_pipe.write_all(payload.as_bytes()).ok()?;
        stdin_pipe.write_all(b"\n").ok()?;
        stdin_pipe.flush().ok()?;

        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).ok()?;
        if n == 0 {
            return None;
        }
        parse_response_line(&line, id)
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn parse_response_line(line: &str, expected_id: u64) -> Option<WorkerResponse> {
    let resp: WorkerResponse = serde_json::from_str(line.trim_end()).ok()?;
    if resp.id != expected_id {
        return None;
    }
    Some(resp)
}

struct WorkerInner {
    process: Option<WorkerProcess>,
    disabled_for: Option<PathBuf>,
    next_id: u64,
}

impl Default for WorkerInner {
    fn default() -> Self {
        Self {
            process: None,
            disabled_for: None,
            next_id: 1,
        }
    }
}

#[derive(Clone, Default)]
pub struct SecWorker(Arc<Mutex<WorkerInner>>);

impl SecWorker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&self) {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.process = None;
        inner.disabled_for = None;
    }

    pub fn shutdown(&self) {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.process = None;
    }

    pub fn prewarm(&self, bin: &Path) {
        let ls = vec!["ls".into(), "--json".into()];
        let _ = self.try_run(bin, &ls, None, None);
    }

    pub fn try_run(
        &self,
        bin: &Path,
        args: &[String],
        stdin: Option<&str>,
        since_gen: Option<u64>,
    ) -> WorkerAttempt {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(disabled) = inner.disabled_for.as_deref() {
            if disabled == bin {
                return WorkerAttempt::Fallback;
            }
            inner.disabled_for = None;
        }

        if inner.process.as_ref().is_some_and(|p| p.bin != bin) {
            inner.process = None;
        }

        for attempt in 0..2 {
            let is_retry = attempt > 0;
            if inner.process.is_none() {
                match WorkerProcess::spawn(bin) {
                    Ok(proc) => inner.process = Some(proc),
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        return WorkerAttempt::BinaryNotFound;
                    }
                    Err(_) => return WorkerAttempt::Fallback,
                }
            }

            let id = inner.next_id;
            inner.next_id = inner.next_id.wrapping_add(1).max(1);

            let resp = inner
                .process
                .as_mut()
                .and_then(|p| p.call(id, args, stdin, since_gen));
            if let Some(resp) = resp {
                if let Some(proc) = inner.process.as_mut() {
                    proc.served_any = true;
                }
                if resp.fallback {
                    return WorkerAttempt::Fallback;
                }
                return WorkerAttempt::Output(RawOutput {
                    exit_code: resp.exit,
                    stdout: resp.stdout,
                    stderr: resp.stderr,
                    gen: resp.gen,
                    unchanged: resp.unchanged,
                });
            }

            let was_warm = inner.process.as_ref().is_some_and(|p| p.served_any);
            inner.process = None;

            if was_warm && !is_retry {
                continue;
            }
            if !was_warm && !is_retry {
                // Binary exited or returned non-JSON before answering a single
                // request (e.g. older CLI without __worker).
                inner.disabled_for = Some(bin.to_path_buf());
            }
            return WorkerAttempt::Fallback;
        }

        WorkerAttempt::Fallback
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(unix)]
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    #[cfg(unix)]
    struct TempScript {
        dir: PathBuf,
        path: PathBuf,
    }

    #[cfg(unix)]
    impl TempScript {
        fn new(body: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "sec-worker-test-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join("mock-sec");
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            Self { dir, path }
        }
    }

    #[cfg(unix)]
    impl Drop for TempScript {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn eligibility_matches_supported_commands() {
        for args in [
            vec!["ls", "--json"],
            vec!["ls", "app", "--json"],
            vec!["ls", "app@prod", "--json"],
            vec!["version", "--json"],
            vec!["get", "app/KEY", "--json"],
            vec!["get", "app/KEY", "--peek"],
            vec!["get", "app/KEY", "--fingerprint"],
            vec!["get", "app/KEY", "--prev", "1", "--json"],
            vec!["otp", "app/TOTP", "--json"],
            vec!["history", "app/KEY", "--json"],
            vec!["gen", "app/KEY", "--len", "32", "--clip"],
            vec!["meta", "app/KEY", "--note", "desc"],
            vec!["rm", "app/KEY"],
            vec!["undo", "app/KEY"],
            vec!["redo", "app/KEY"],
        ] {
            let args: Vec<String> = args.into_iter().map(String::from).collect();
            assert!(is_worker_eligible(&args, false), "expected eligible: {args:?}");
            assert!(!is_worker_eligible(&args, true), "stdin must disable non-set worker cmd: {args:?}");
        }

        assert!(is_worker_eligible(
            &["set".into(), "app/KEY".into(), "--stdin".into()],
            true
        ));
        assert!(!is_worker_eligible(
            &["set".into(), "app/KEY".into(), "--from-file".into(), "a".into()],
            true
        ));

        for args in [
            vec!["ls"],
            vec!["ls", "--all", "--json"],
            vec!["get", "app/KEY", "--clip"],
            vec!["get", "app/KEY", "--once", "--json"],
            vec!["set", "app/KEY", "--stdin"],
            vec!["rm", "app", "--all"],
            vec!["share", "ls", "--json"],
        ] {
            let args: Vec<String> = args.into_iter().map(String::from).collect();
            assert!(!is_worker_eligible(&args, false), "expected ineligible: {args:?}");
        }
    }

    #[test]
    fn parses_valid_responses_and_rejects_mismatched_or_garbage_lines() {
        assert_eq!(
            parse_response_line(
                r#"{"id":7,"exit":0,"stdout":"{\"v\":1}","stderr":"","gen":4}"#,
                7
            ),
            Some(WorkerResponse {
                id: 7,
                fallback: false,
                exit: 0,
                stdout: r#"{"v":1}"#.into(),
                stderr: String::new(),
                gen: 4,
                unchanged: false,
            })
        );
        assert_eq!(
            parse_response_line(r#"{"id":8,"fallback":true}"#, 8),
            Some(WorkerResponse {
                id: 8,
                fallback: true,
                exit: 0,
                stdout: String::new(),
                stderr: String::new(),
                gen: 0,
                unchanged: false,
            })
        );
        assert_eq!(parse_response_line(r#"{"id":9,"exit":0}"#, 8), None);
        assert_eq!(parse_response_line("usage: sec <command>", 1), None);
        assert_eq!(parse_response_line("", 1), None);
    }

    #[cfg(unix)]
    #[test]
    fn handles_responses_and_per_request_fallback_keeping_worker_alive() {
        let count_file = std::env::temp_dir().join(format!(
            "sec-worker-spawns-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let script = TempScript::new(&format!(
            r#"
echo x >> "{}"
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -E 's/.*"id":([0-9]+).*/\1/')
  case "$line" in
    *'"hotp/K"'*)
      printf '{{"id":%s,"fallback":true}}\n' "$id"
      ;;
    *)
      printf '{{"id":%s,"exit":0,"stdout":"ok-%s","stderr":"","gen":1}}\n' "$id" "$id"
      ;;
  esac
done
"#,
            count_file.display()
        ));

        let worker = SecWorker::new();
        let ls = vec!["ls".into(), "--json".into()];
        let hotp = vec!["otp".into(), "hotp/K".into(), "--json".into()];

        assert_eq!(
            worker.try_run(&script.path, &ls, None, None),
            WorkerAttempt::Output(RawOutput {
                exit_code: 0,
                stdout: "ok-1".into(),
                stderr: String::new(),
                gen: 1,
                unchanged: false,
            })
        );
        assert_eq!(
            worker.try_run(&script.path, &hotp, None, None),
            WorkerAttempt::Fallback
        );
        assert_eq!(
            worker.try_run(&script.path, &ls, None, None),
            WorkerAttempt::Output(RawOutput {
                exit_code: 0,
                stdout: "ok-3".into(),
                stderr: String::new(),
                gen: 1,
                unchanged: false,
            })
        );

        let spawns = fs::read_to_string(&count_file).unwrap().lines().count();
        let _ = fs::remove_file(&count_file);
        assert_eq!(spawns, 1, "worker should stay alive across fallback responses");
    }

    #[cfg(unix)]
    #[test]
    fn disables_worker_for_old_binary_until_reset() {
        let count_file = std::env::temp_dir().join(format!(
            "sec-worker-old-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let script = TempScript::new(&format!(
            r#"
echo x >> "{}"
exit 2
"#,
            count_file.display()
        ));

        let worker = SecWorker::new();
        let ls = vec!["ls".into(), "--json".into()];
        assert_eq!(
            worker.try_run(&script.path, &ls, None, None),
            WorkerAttempt::Fallback
        );
        assert_eq!(
            worker.try_run(&script.path, &ls, None, None),
            WorkerAttempt::Fallback
        );
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 1);

        worker.reset();
        assert_eq!(
            worker.try_run(&script.path, &ls, None, None),
            WorkerAttempt::Fallback
        );
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 2);
        let _ = fs::remove_file(&count_file);
    }

    #[cfg(unix)]
    #[test]
    fn retries_once_when_warm_worker_dies_mid_session() {
        let script = TempScript::new(
            r#"
IFS= read -r line || exit 0
id=$(printf '%s\n' "$line" | sed -E 's/.*"id":([0-9]+).*/\1/')
printf '{"id":%s,"exit":0,"stdout":"alive-%s","stderr":""}\n' "$id" "$id"
# Exit right after the first request so the second request hits EOF.
exit 0
"#,
        );

        let worker = SecWorker::new();
        let ls = vec!["ls".into(), "--json".into()];
        assert_eq!(
            worker.try_run(&script.path, &ls, None, None),
            WorkerAttempt::Output(RawOutput {
                exit_code: 0,
                stdout: "alive-1".into(),
                stderr: String::new(),
                gen: 0,
                unchanged: false,
            })
        );
        // Second call sees EOF from dead warm worker, respawns once, and succeeds.
        assert_eq!(
            worker.try_run(&script.path, &ls, None, None),
            WorkerAttempt::Output(RawOutput {
                exit_code: 0,
                stdout: "alive-3".into(),
                stderr: String::new(),
                gen: 0,
                unchanged: false,
            })
        );
    }

    #[test]
    fn reports_binary_not_found_without_disabling() {
        let worker = SecWorker::new();
        let missing = Path::new("/nonexistent/sec-binary-for-test");
        let ls = vec!["ls".into(), "--json".into()];
        assert_eq!(
            worker.try_run(missing, &ls, None, None),
            WorkerAttempt::BinaryNotFound
        );
    }
}
