use std::ffi::c_void;
use std::mem::size_of;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::mpsc;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Threading::CREATE_NO_WINDOW;
use xentinel_protocol::messages::ShellKind;

pub const MAX_SHELL_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

const READ_BUF_BYTES: usize = 4096;
const CHUNK_CHANNEL_CAP: usize = 64;
const EXIT_WAIT_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamChunk {
    pub is_stderr: bool,
    pub chunk: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
}

struct JobObjectGuard(HANDLE);

unsafe impl Send for JobObjectGuard {}

impl JobObjectGuard {
    fn create_kill_on_close() -> Option<Self> {
        let handle = unsafe { CreateJobObjectW(None, None) }.ok()?;
        let guard = Self(handle);
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                guard.0,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok.is_err() {
            return None;
        }
        Some(guard)
    }

    fn assign_raw_process(&self, raw_handle: *mut c_void) -> bool {
        if raw_handle.is_null() {
            return false;
        }
        unsafe { AssignProcessToJobObject(self.0, HANDLE(raw_handle)) }.is_ok()
    }

    fn terminate(&self) {
        unsafe {
            let _ = TerminateJobObject(self.0, 1);
        }
    }
}

impl Drop for JobObjectGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub fn append_bounded_utf8(
    target: &mut String,
    used_total: &mut usize,
    chunk: &str,
    max_bytes: usize,
) -> (usize, bool) {
    let remaining = max_bytes.saturating_sub(*used_total);
    if remaining == 0 {
        return (0, !chunk.is_empty());
    }
    if chunk.len() <= remaining {
        target.push_str(chunk);
        *used_total += chunk.len();
        return (chunk.len(), false);
    }
    let mut end = remaining;
    while !chunk.is_char_boundary(end) {
        end -= 1;
    }
    target.push_str(&chunk[..end]);
    *used_total += end;
    (end, true)
}

struct Utf8StreamDecoder {
    pending: Vec<u8>,
}

impl Utf8StreamDecoder {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    fn push(&mut self, bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        self.pending.extend_from_slice(bytes);
        let mut out = String::new();

        loop {
            match std::str::from_utf8(&self.pending) {
                Ok(valid) => {
                    out.push_str(valid);
                    self.pending.clear();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        // Safety: `from_utf8` verified `..valid_up_to` is valid UTF-8.
                        out.push_str(
                            std::str::from_utf8(&self.pending[..valid_up_to])
                                .expect("valid UTF-8 prefix"),
                        );
                    }
                    match err.error_len() {
                        None => {
                            // Carry incomplete trailing multi-byte sequence to the next read.
                            self.pending.drain(..valid_up_to);
                            break;
                        }
                        Some(bad_len) => {
                            out.push('\u{FFFD}');
                            self.pending.drain(..valid_up_to + bad_len);
                        }
                    }
                }
            }
        }

        out
    }

    fn finish(&mut self) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        let out = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending.clear();
        out
    }
}

async fn read_pipe_to_channel<R: AsyncRead + Unpin>(
    mut reader: R,
    is_stderr: bool,
    tx: mpsc::Sender<StreamChunk>,
) {
    let mut buf = [0u8; READ_BUF_BYTES];
    let mut decoder = Utf8StreamDecoder::new();
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => {
                let tail = decoder.finish();
                if !tail.is_empty() {
                    let _ = tx.send(StreamChunk { is_stderr, chunk: tail }).await;
                }
                break;
            }
            Ok(n) => {
                let chunk = decoder.push(&buf[..n]);
                if !chunk.is_empty() && tx.send(StreamChunk { is_stderr, chunk }).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn kill_process_tree(
    job: Option<JobObjectGuard>,
    job_assigned: bool,
    pid: Option<u32>,
    child: &mut tokio::process::Child,
) {
    if job_assigned {
        if let Some(j) = job {
            j.terminate();
            drop(j);
        }
    } else if let Some(pid) = pid {
        let _ = Command::new("taskkill.exe")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .creation_flags(CREATE_NO_WINDOW.0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    let _ = child.start_kill();
    let _ = tokio::time::timeout(EXIT_WAIT_GRACE, child.wait()).await;
}

pub async fn run_oneshot_command(
    shell: ShellKind,
    command: &str,
    timeout_secs: u64,
    mut on_chunk: impl FnMut(StreamChunk),
) -> Result<ShellOutput> {
    let mut cmd = match shell {
        ShellKind::PowerShell => {
            let mut c = Command::new("powershell.exe");
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ]);
            c
        }
        ShellKind::Cmd => {
            let mut c = Command::new("cmd.exe");
            c.args(["/C", command]);
            c
        }
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW.0);

    let mut child = cmd.spawn().context("spawn shell process")?;
    let pid = child.id();
    let job = JobObjectGuard::create_kill_on_close();
    let job_assigned = job
        .as_ref()
        .zip(child.raw_handle())
        .is_some_and(|(j, h)| j.assign_raw_process(h));

    let (chunk_tx, mut chunk_rx) = mpsc::channel::<StreamChunk>(CHUNK_CHANNEL_CAP);
    let stdout_task = child
        .stdout
        .take()
        .map(|out| tokio::spawn(read_pipe_to_channel(out, false, chunk_tx.clone())));
    let stderr_task = child
        .stderr
        .take()
        .map(|err| tokio::spawn(read_pipe_to_channel(err, true, chunk_tx.clone())));
    drop(chunk_tx);

    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut used_bytes = 0usize;
    let mut truncated = false;
    let mut timed_out = false;
    let mut exit_code = -1i32;
    let mut child_exited = false;
    let mut chunks_open = true;

    let mut push_chunk = |sc: StreamChunk| {
        let target = if sc.is_stderr {
            &mut stderr
        } else {
            &mut stdout
        };
        let (written, clipped) =
            append_bounded_utf8(target, &mut used_bytes, &sc.chunk, MAX_SHELL_OUTPUT_BYTES);
        if clipped {
            truncated = true;
        }
        if written > 0 {
            let emit = if written == sc.chunk.len() {
                sc
            } else {
                StreamChunk {
                    is_stderr: sc.is_stderr,
                    chunk: sc.chunk[..written].to_string(),
                }
            };
            on_chunk(emit);
        }
    };

    let sleep = tokio::time::sleep(Duration::from_secs(timeout_secs.max(1)));
    tokio::pin!(sleep);

    while !child_exited || chunks_open {
        tokio::select! {
            _ = &mut sleep => {
                timed_out = true;
                break;
            }
            maybe_chunk = chunk_rx.recv(), if chunks_open => {
                match maybe_chunk {
                    Some(sc) => push_chunk(sc),
                    None => chunks_open = false,
                }
            }
            status = child.wait(), if !child_exited => {
                child_exited = true;
                exit_code = status.ok().and_then(|s| s.code()).unwrap_or(-1);
            }
        }
    }

    if timed_out {
        if let Some(task) = stdout_task {
            task.abort();
        }
        if let Some(task) = stderr_task {
            task.abort();
        }
        kill_process_tree(job, job_assigned, pid, &mut child).await;
        while let Ok(sc) = chunk_rx.try_recv() {
            push_chunk(sc);
        }
        exit_code = -1;
    } else {
        if let Some(task) = stdout_task {
            let _ = task.await;
        }
        if let Some(task) = stderr_task {
            let _ = task.await;
        }
    }

    Ok(ShellOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oneshot_shell_enforces_timeout_and_captures_exit_code() {
        let mut chunks = Vec::new();
        let ok = run_oneshot_command(
            ShellKind::PowerShell,
            "Write-Output 'xentinel-ok'",
            10,
            |c| chunks.push(c),
        )
        .await
        .unwrap();
        assert_eq!(ok.exit_code, 0);
        assert!(ok.stdout.contains("xentinel-ok"));
        assert!(!ok.timed_out);
        assert!(!chunks.is_empty());

        let cmd_ok = run_oneshot_command(ShellKind::Cmd, "echo cmd-ok", 10, |_| {})
            .await
            .unwrap();
        assert_eq!(cmd_ok.exit_code, 0);
        assert!(cmd_ok.stdout.contains("cmd-ok"));

        let timed = run_oneshot_command(
            ShellKind::PowerShell,
            "Start-Sleep -Seconds 5",
            1,
            |_| {},
        )
        .await
        .unwrap();
        assert!(timed.timed_out);
        assert_ne!(timed.exit_code, 0);
    }

    #[test]
    fn append_bounded_utf8_respects_cap_and_char_boundaries() {
        let mut out = String::new();
        let mut used = 0usize;
        let (n1, c1) = append_bounded_utf8(&mut out, &mut used, "abc", 6);
        assert_eq!((n1, c1), (3, false));
        // "🔒" is 4 bytes; only 3 bytes remain, so it must clip cleanly to 0 bytes.
        let (n2, c2) = append_bounded_utf8(&mut out, &mut used, "🔒", 6);
        assert_eq!((n2, c2), (0, true));
        assert_eq!(out, "abc");
        assert_eq!(used, 3);
    }

    #[test]
    fn utf8_stream_decoder_handles_split_multibyte_chars_and_eof_truncation() {
        let sample = "café 🔒 aman — selesai";
        let mut decoder = Utf8StreamDecoder::new();
        let mut rebuilt = String::new();
        for b in sample.as_bytes() {
            rebuilt.push_str(&decoder.push(std::slice::from_ref(b)));
        }
        rebuilt.push_str(&decoder.finish());
        assert_eq!(rebuilt, sample);
        assert!(!rebuilt.contains('\u{FFFD}'));

        // Split 4-byte emoji mid-sequence across two chunks.
        let emoji = "🔒".as_bytes();
        let mut dec2 = Utf8StreamDecoder::new();
        let p1 = dec2.push(&emoji[..2]);
        let p2 = dec2.push(&emoji[2..]);
        let tail = dec2.finish();
        assert_eq!(format!("{p1}{p2}{tail}"), "🔒");

        // Genuinely truncated sequence at EOF emits replacement char cleanly on finish().
        let mut dec3 = Utf8StreamDecoder::new();
        assert_eq!(dec3.push(&emoji[..2]), "");
        assert_eq!(dec3.finish(), "\u{FFFD}");
    }
}
