//! `intent.accept` 的执行面：**默认关**，只有显式 `--verify-accept` 才跑。
//!
//! 这是"执行提交里记下来的命令"= 在本机跑陌生人的代码，所以每一条限制都有理由：
//!  · **不走 shell**：按空白切成 argv，出现 `|` `>` `<` `$` `;` `&` `` ` `` `(` `)` 直接拒
//!    （`accept_shell_meta`）。`sh -c` 会把提交内容变成任意脚本，这不是"判据"该有的能力。
//!  · **单条超时**：默认 60 秒，超时杀进程（Windows 连子进程一起 `taskkill /T`）；
//!    超时的判据算**没通过**，不算"跳过"。
//!  · **输出截断**：只留前 2 KB，另记总字节数；截断处明写，不许假装输出就这么短。
//!  · **密钥粗筛**：常见的 token 前缀在摘要里打码 —— 判据的输出会进日志/证据，密钥不能跟着走。
//!
//! 调用方还欠一条：**只对已认领范围内的改动跑**（`gate::check` 判 `Allowed`），否则一次
//! `pull` + 一次例行预检就可能在维护者机器上执行陌生人的命令。

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::hash::Hash;
use crate::keys::{TrustEntry, public_key_id};
use crate::repo::RepoError;
use crate::signing::{KeyFile, public_key_bytes, verify_signature};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_OUTPUT_CAP: usize = 2048;
pub const SIGNATURE_SCHEMA: &str = "trit-accept-signature-v1";

/// 一条判据的执行结果。`exit=None` 表示没跑起来（spawn 失败）或被超时杀掉。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptOutcome {
    pub command: String,
    pub exit: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub output_excerpt: String,
    pub output_bytes: usize,
    pub truncated: bool,
}

impl AcceptOutcome {
    pub fn passed(&self) -> bool {
        !self.timed_out && self.exit == Some(0)
    }
}

/// 一批判据的结果。空集算通过（没有判据就是没有要验的），但调用方要显式说明这一点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptReport {
    pub outcomes: Vec<AcceptOutcome>,
}

impl AcceptReport {
    pub fn passed(&self) -> bool {
        self.outcomes.iter().all(AcceptOutcome::passed)
    }

    pub fn failed(&self) -> impl Iterator<Item = &AcceptOutcome> {
        self.outcomes.iter().filter(|outcome| !outcome.passed())
    }
}

/// 回执签名写在回执对象里；签名覆盖回执正文与签名元数据，只排除签名字节本身。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptSignature {
    pub schema: String,
    pub key_id: String,
    pub algorithm: String,
    pub signature: String,
    pub signed_at_ms: u64,
}

/// 判据执行的不可变回执：证明"这台机器、这个树、这批认领下，到底跑了什么、结果如何"。
///
/// 只打印结果不够——打印完就没了，事后审计只能信口述。回执进对象库（内容寻址），
/// 摘要进哈希链（`accept` 事件），于是"跑过"这件事本身可复核、可反驳。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptReceipt {
    pub schema: u32,
    pub tree: Hash,
    pub base: Option<Hash>,
    pub session: String,
    pub claim_ids: Vec<String>,
    pub outcomes: Vec<AcceptOutcome>,
    pub passed: bool,
    pub at_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<AcceptSignature>,
}

impl AcceptReceipt {
    pub const SCHEMA: u32 = 1;

    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }

    pub fn id(&self) -> Result<Hash, serde_json::Error> {
        Ok(Hash::of(&self.encode()?))
    }

    /// 签名覆盖回执正文与签名元数据（schema/key_id/algorithm/signed_at_ms），只排除签名字节本身。
    fn signed_body(&self, signature: &AcceptSignature) -> Result<Vec<u8>, serde_json::Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            schema: u32,
            tree: Hash,
            base: Option<Hash>,
            session: &'a str,
            claim_ids: &'a [String],
            outcomes: &'a [AcceptOutcome],
            passed: bool,
            at_secs: u64,
            signature_schema: &'a str,
            key_id: &'a str,
            algorithm: &'a str,
            signed_at_ms: u64,
        }
        serde_json::to_vec(&Body {
            schema: self.schema,
            tree: self.tree,
            base: self.base,
            session: &self.session,
            claim_ids: &self.claim_ids,
            outcomes: &self.outcomes,
            passed: self.passed,
            at_secs: self.at_secs,
            signature_schema: &signature.schema,
            key_id: &signature.key_id,
            algorithm: &signature.algorithm,
            signed_at_ms: signature.signed_at_ms,
        })
    }

    pub fn sign(&mut self, key: &KeyFile, signed_at_ms: u64) -> Result<(), RepoError> {
        let mut signature = AcceptSignature {
            schema: SIGNATURE_SCHEMA.to_string(),
            key_id: key.key_id.clone(),
            algorithm: "ed25519".to_string(),
            signature: String::new(),
            signed_at_ms,
        };
        let body = self
            .signed_body(&signature)
            .map_err(|err| RepoError::BadHead(format!("回执正文编码失败：{err}")))?;
        signature.signature = key.sign_hex(&body)?;
        self.signature = Some(signature);
        Ok(())
    }

    pub fn verify_with_trust(&self, entry: &TrustEntry) -> Result<(), RepoError> {
        let signature = self
            .signature
            .as_ref()
            .ok_or_else(|| RepoError::BadHead("回执未签名".to_string()))?;
        if entry.key_id != signature.key_id {
            return Err(RepoError::BadHead(format!(
                "回执签名 key_id {} 与信任记录 {} 不符",
                signature.key_id, entry.key_id
            )));
        }
        let public = entry
            .public_key
            .as_deref()
            .ok_or_else(|| RepoError::BadHead(format!("回执签名 key {} 没有公钥", entry.key_id)))?;
        if signature.signed_at_ms < entry.added_at_ms {
            return Err(RepoError::BadHead(format!(
                "回执签名时间早于 key {} 加入信任表",
                entry.key_id
            )));
        }
        if entry
            .revoked_at_ms
            .is_some_and(|at| signature.signed_at_ms > at)
        {
            return Err(RepoError::BadHead(format!(
                "回执签名时 key {} 已吊销",
                entry.key_id
            )));
        }
        if !matches!(entry.role.as_str(), "author" | "auditor" | "release") {
            return Err(RepoError::BadHead(format!(
                "回执签名 key {} 的角色不能签判据回执",
                entry.key_id
            )));
        }
        self.verify_signature(public)
    }

    pub fn verify_signature(&self, public: &str) -> Result<(), RepoError> {
        let signature = self
            .signature
            .as_ref()
            .ok_or_else(|| RepoError::BadHead("回执未签名".to_string()))?;
        if signature.schema != SIGNATURE_SCHEMA || signature.algorithm != "ed25519" {
            return Err(RepoError::BadHead(
                "回执签名的 schema 或 algorithm 不受支持".to_string(),
            ));
        }
        if public_key_id(&public_key_bytes(public)?) != signature.key_id {
            return Err(RepoError::BadHead(format!(
                "回执签名 key_id {} 与公钥指纹不符",
                signature.key_id
            )));
        }
        let body = self
            .signed_body(signature)
            .map_err(|err| RepoError::BadHead(format!("回执正文编码失败：{err}")))?;
        verify_signature(public, &signature.signature, &body)
            .map_err(|err| RepoError::BadHead(format!("回执签名不通过：{err}")))
    }
}

/// 判据命令本身的问题：不是"没通过"，是"根本不该跑"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptError {
    /// 含 shell 元字符（或为空）：拒绝执行，理由是"判据不是脚本"。
    ShellMeta { command: String, meta: char },
    /// 空命令：`--accept ""` 这种。
    Empty,
}

impl std::fmt::Display for AcceptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ShellMeta { command, meta } => write!(
                f,
                "判据里含 shell 元字符 `{meta}`，拒绝执行：{command}（判据是 argv，不是脚本）"
            ),
            Self::Empty => f.write_str("判据是空串"),
        }
    }
}

/// 判据不是脚本：这些字符一律拒绝（`sh -c` 会把提交内容变成任意脚本）。
fn is_shell_meta(c: char) -> bool {
    matches!(
        c,
        '|' | '>' | '<' | '$' | ';' | '&' | '`' | '(' | ')' | '\n' | '\r'
    )
}

/// 按空白切 argv；含 shell 元字符或为空 ⇒ 拒绝。
pub fn split_argv(command: &str) -> Result<Vec<String>, AcceptError> {
    if let Some(meta) = command.chars().find(|c| is_shell_meta(*c)) {
        return Err(AcceptError::ShellMeta {
            command: command.to_string(),
            meta,
        });
    }
    let argv: Vec<String> = command.split_whitespace().map(str::to_string).collect();
    if argv.is_empty() {
        return Err(AcceptError::Empty);
    }
    Ok(argv)
}

/// 常见密钥打码：判据输出会进日志/证据，密钥不能跟着走。
///
/// 三层防线：先整块吞掉 PEM 私钥，再按字段名（`TOKEN=`、`AWS_SECRET_ACCESS_KEY=`、
/// `Authorization: Bearer`）打码值，最后按已知 token 前缀扫剩下的裸 token。
pub fn redact(text: &str) -> String {
    let without_pem = redact_pem_blocks(text);
    let without_fields = redact_sensitive_fields(&without_pem);
    let without_bare = redact_bare_secret_lines(&without_fields);
    redact_prefixed_tokens(&without_bare)
}

fn redact_pem_blocks(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    let mut search = 0usize;
    while let Some(rel) = lower[search..].find("-----begin ") {
        let start = search + rel;
        let Some(rel_key) = lower[start..].find("private key-----") else {
            search = start + "-----begin ".len();
            continue;
        };
        let key_end = start + rel_key + "private key-----".len();
        let tail = &lower[key_end..];
        let Some(rel_end) = tail.find("-----end ") else {
            out.push_str(&text[last..start]);
            out.push_str("<已打码>");
            return out;
        };
        let end_start = key_end + rel_end;
        let Some(rel_final) = lower[end_start..].find("private key-----") else {
            out.push_str(&text[last..start]);
            out.push_str("<已打码>");
            return out;
        };
        let end = end_start + rel_final + "private key-----".len();
        out.push_str(&text[last..start]);
        out.push_str("<已打码>");
        last = end;
        search = end;
    }
    out.push_str(&text[last..]);
    out
}

fn redact_sensitive_fields(text: &str) -> String {
    const NAMES: [&str; 14] = [
        "aws_secret_access_key",
        "aws_access_key_id",
        "github_token",
        "gh_token",
        "authorization",
        "client_secret",
        "secret_key",
        "private_key",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "secret",
        "token",
    ];
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut ranges = Vec::new();
    for name in NAMES {
        let mut at = 0usize;
        while let Some(rel) = lower[at..].find(name) {
            let pos = at + rel;
            let end_name = pos + name.len();
            let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
            let after_ok = end_name == bytes.len() || !is_ident_byte(bytes[end_name]);
            at = end_name;
            if !before_ok || !after_ok {
                continue;
            }
            let mut index = end_name;
            while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            if index == bytes.len() || !matches!(bytes[index], b'=' | b':') {
                continue;
            }
            index += 1;
            while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            for scheme in [
                b"bearer".as_slice(),
                b"token".as_slice(),
                b"basic".as_slice(),
            ] {
                if index + scheme.len() < bytes.len()
                    && bytes[index..index + scheme.len()].eq_ignore_ascii_case(scheme)
                    && bytes[index + scheme.len()].is_ascii_whitespace()
                {
                    index += scheme.len();
                    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                        index += 1;
                    }
                    break;
                }
            }
            if index == bytes.len() {
                continue;
            }
            let quote = matches!(bytes[index], b'"' | b'\'');
            let value_start = if quote { index + 1 } else { index };
            let value_end = if quote {
                text[value_start..]
                    .find(bytes[index] as char)
                    .map(|rel| value_start + rel)
                    .unwrap_or(bytes.len())
            } else {
                let mut end = value_start;
                while end < bytes.len()
                    && !bytes[end].is_ascii_whitespace()
                    && !matches!(bytes[end], b'"' | b'\'' | b',' | b';' | b'}' | b']')
                {
                    end += 1;
                }
                end
            };
            if value_end > value_start {
                ranges.push((value_start, value_end));
            }
        }
    }
    if ranges.is_empty() {
        return text.to_string();
    }
    ranges.sort_unstable();
    ranges.dedup();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for (start, end) in ranges {
        if start < last {
            continue;
        }
        out.push_str(&text[last..start]);
        out.push_str("<已打码>");
        last = end;
    }
    out.push_str(&text[last..]);
    out
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn redact_bare_secret_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let core = line.trim_end_matches('\r');
        let trimmed = core.trim();
        let looks_like_aws_secret = trimmed.len() == 40
            && trimmed
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
            && trimmed.bytes().any(|byte| byte.is_ascii_uppercase())
            && trimmed.bytes().any(|byte| byte.is_ascii_lowercase())
            && trimmed.bytes().any(|byte| byte.is_ascii_digit());
        if looks_like_aws_secret {
            out.push_str("<已打码>");
            if line.ends_with('\r') {
                out.push('\r');
            }
        } else {
            out.push_str(line);
        }
    }
    out
}

fn redact_prefixed_tokens(text: &str) -> String {
    const PREFIXES: [&str; 15] = [
        "github_pat_",
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "glpat-",
        "sk_live_",
        "sk-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "AKIA",
        "ASIA",
    ];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let mut best: Option<(usize, &str)> = None;
        for prefix in PREFIXES {
            if let Some(pos) = rest.find(prefix)
                && best.is_none_or(|(found, _)| pos < found)
            {
                best = Some((pos, prefix));
            }
        }
        let Some((pos, prefix)) = best else {
            out.push_str(rest);
            return out;
        };
        out.push_str(&rest[..pos]);
        out.push_str(prefix);
        out.push_str("<已打码>");
        let body = &rest[pos + prefix.len()..];
        let end = body
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .unwrap_or(body.len());
        rest = &body[end..];
    }
}

/// 跑一批判据。`cwd` 是仓库根；`cap` 是每条输出保留的字节数。
///
/// 单条失败不中断后续（要不修完一条又冒出下一条，智能体得多跑几轮）；
/// 超时的那条按"没通过"算。
pub fn run(
    commands: &[String],
    cwd: &Path,
    timeout: Duration,
    cap: usize,
) -> Result<AcceptReport, AcceptError> {
    let mut outcomes = Vec::with_capacity(commands.len());
    for command in commands {
        let argv = split_argv(command)?;
        outcomes.push(run_one(command, &argv, cwd, timeout, cap));
    }
    Ok(AcceptReport { outcomes })
}

fn run_one(
    command: &str,
    argv: &[String],
    cwd: &Path,
    timeout: Duration,
    cap: usize,
) -> AcceptOutcome {
    let started = Instant::now();
    let mut child = match Command::new(&argv[0])
        .args(&argv[1..])
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            return AcceptOutcome {
                command: command.to_string(),
                exit: None,
                timed_out: false,
                duration_ms: started.elapsed().as_millis() as u64,
                output_excerpt: format!("启动失败：{err}"),
                output_bytes: 0,
                truncated: false,
            };
        }
    };

    // 输出必须边跑边抽干：管道写满（~64 KB）子进程会卡住，超时就会变成假红。
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let drain_out = stdout.map(|source| std::thread::spawn(move || drain(source, cap)));
    let drain_err = stderr.map(|source| std::thread::spawn(move || drain(source, cap)));

    let mut timed_out = false;
    let mut status = None;
    loop {
        match child.try_wait() {
            Ok(Some(exit)) => {
                status = Some(exit);
                break;
            }
            Ok(None) => {}
            Err(_) => break,
        }
        if started.elapsed() >= timeout {
            timed_out = true;
            kill_tree(child.id());
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let (mut text, mut bytes, mut truncated) = drain_out
        .map(|handle| handle.join().unwrap_or_default())
        .unwrap_or_default();
    let (err_text, err_bytes, err_truncated) = drain_err
        .map(|handle| handle.join().unwrap_or_default())
        .unwrap_or_default();
    if !err_text.trim().is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&err_text);
    }
    bytes += err_bytes;
    truncated |= err_truncated;

    AcceptOutcome {
        command: command.to_string(),
        exit: status.and_then(|status| status.code()),
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
        output_excerpt: redact(&text),
        output_bytes: bytes,
        truncated,
    }
}

/// 读干一条管道：只留前 `cap` 字节，其余照读照数（不读会卡住子进程）。
fn drain(mut reader: impl Read, cap: usize) -> (String, usize, bool) {
    let mut kept: Vec<u8> = Vec::new();
    let mut total = 0usize;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                total += read;
                if kept.len() < cap {
                    let room = cap - kept.len();
                    kept.extend_from_slice(&buf[..read.min(room)]);
                }
            }
        }
    }
    (
        String::from_utf8_lossy(&kept).to_string(),
        total,
        total > kept.len(),
    )
}

/// 超时杀进程。Windows 连子进程一起杀（`/T`）；POSIX 上尽力杀进程组再杀自己。
fn kill_tree(pid: u32) {
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-KILL", &format!("-{pid}")])
            .stderr(Stdio::null())
            .status();
        let _ = Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_rejects_shell_meta_and_empty() {
        assert_eq!(
            split_argv("cargo test -q"),
            Ok(vec![
                "cargo".to_string(),
                "test".to_string(),
                "-q".to_string()
            ])
        );
        for bad in [
            "echo a > b",
            "a | b",
            "a && b",
            "a $(id)",
            "a `id`",
            "a;b",
            "a\nb",
            "a & b",
        ] {
            assert!(
                matches!(split_argv(bad), Err(AcceptError::ShellMeta { .. })),
                "{bad} 本该被拒"
            );
        }
        assert_eq!(split_argv("   "), Err(AcceptError::Empty));
    }

    #[test]
    fn secrets_are_masked_in_excerpts() {
        let out = redact("token=ghp_abcdef123456 and sk-zzz9 plus keep_this");
        assert!(!out.contains("ghp_abcdef"), "{out}");
        assert!(!out.contains("sk-zzz9"), "{out}");
        assert!(out.contains("keep_this"), "{out}");
        assert!(redact("github_pat_11ABC").contains("<已打码>"));
    }

    #[test]
    fn expanded_secret_shapes_are_masked() {
        let out = redact(
            "GITHUB_TOKEN=ghs_FAKE16C7e42F292c6912E7710c838347Ae178B4a\n\
             AWS_SECRET_ACCESS_KEY=abcd/efgh+ijkl==\n\
             Authorization: Bearer tok.abc\n\
             AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n\
             SLACK=xoxb-1234567890-abcdef\n\
             GITLAB=glpat-abcdef123456\n\
             STRIPE=sk_live_abcdef123456",
        );
        for leaked in [
            "ghs_FAKE16C7e42F292c6912E7710c838347Ae178B4a",
            "abcd/efgh+ijkl==",
            "tok.abc",
            "AKIAIOSFODNN7EXAMPLE",
            "xoxb-1234567890-abcdef",
            "glpat-abcdef123456",
            "sk_live_abcdef123456",
        ] {
            assert!(!out.contains(leaked), "{leaked} 未打码：{out}");
        }
        assert!(out.contains("<已打码>"), "{out}");
    }

    #[test]
    fn pem_private_key_is_masked_as_a_whole_block() {
        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        let out = redact(pem);
        assert!(!out.contains("MIIEowIBAAKCAQEA"), "{out}");
        assert!(out.contains("<已打码>"), "{out}");
    }

    #[test]
    fn bare_aws_secret_output_is_masked() {
        let secret = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0";
        assert_eq!(secret.len(), 40);
        let out = redact(secret);
        assert!(!out.contains(secret), "{out}");
        assert!(out.contains("<已打码>"), "{out}");
    }

    #[test]
    fn passing_and_failing_commands_are_told_apart() {
        // `cargo --version` 在两个平台上都有；失败那条用一个必然不存在的参数。
        let cwd = std::env::temp_dir();
        let report = run(
            &[
                "cargo --version".to_string(),
                "cargo --definitely-not-a-flag".to_string(),
            ],
            &cwd,
            Duration::from_secs(60),
            2048,
        )
        .unwrap();
        assert_eq!(report.outcomes.len(), 2);
        assert!(report.outcomes[0].passed(), "{:?}", report.outcomes[0]);
        assert!(!report.outcomes[1].passed(), "{:?}", report.outcomes[1]);
        assert_eq!(report.failed().count(), 1);
        assert!(!report.passed());
    }

    #[test]
    fn timeout_kills_and_counts_as_failure() {
        // 平台各一条"能跑很久"的命令：argv 形态，不需要 shell。
        #[cfg(windows)]
        let command = "cmd /c ping -n 20 127.0.0.1";
        #[cfg(unix)]
        let command = "sleep 20";
        let report = run(
            &[command.to_string()],
            &std::env::temp_dir(),
            Duration::from_millis(300),
            2048,
        )
        .unwrap();
        let outcome = &report.outcomes[0];
        assert!(outcome.timed_out, "应当判超时：{outcome:?}");
        assert!(!outcome.passed(), "超时算没通过");
        assert!(
            outcome.duration_ms < 15_000,
            "超时后不能还等 20 秒：{outcome:?}"
        );
    }

    #[test]
    fn output_is_capped_and_truncation_is_declared() {
        // 用 cargo 的长输出（--list 会打很多行）压 200 字节上限。
        let report = run(
            &["cargo --list".to_string()],
            &std::env::temp_dir(),
            Duration::from_secs(60),
            200,
        )
        .unwrap();
        let outcome = &report.outcomes[0];
        assert!(outcome.output_excerpt.len() <= 200, "{outcome:?}");
        assert!(
            outcome.output_bytes > outcome.output_excerpt.len(),
            "{outcome:?}"
        );
        assert!(outcome.truncated, "{outcome:?}");
    }
}
