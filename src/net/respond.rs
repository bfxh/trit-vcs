//! JSON 响应写出（从 `net/mod.rs` 抽出，控制该文件的模块预算）。
//!
//! 只负责把 `{ok, kind, message}` 或任意 JSON 值连同 `connection: close` 写回去；
//! 状态码到 reason 短语的映射集中在这里，别的模块不再各写一份。

use std::io::Write;
use std::net::TcpStream;

use super::{NetError, Request};

pub(super) fn respond_json(
    stream: &mut TcpStream,
    status: u16,
    kind: &str,
    message: &str,
    extra: &[(&str, &str)],
) -> Result<(), NetError> {
    let value = serde_json::json!({"ok": status < 400, "kind": kind, "message": message});
    respond_with_headers(stream, status, &value, extra)
}

pub(super) fn respond_json_value(
    stream: &mut TcpStream,
    status: u16,
    value: &serde_json::Value,
    extra: &[(&str, &str)],
) -> Result<(), NetError> {
    respond_with_headers(stream, status, value, extra)
}

fn respond_with_headers(
    stream: &mut TcpStream,
    status: u16,
    value: &serde_json::Value,
    extra: &[(&str, &str)],
) -> Result<(), NetError> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    for (name, value) in extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&body)?;
    Ok(())
}

pub(super) fn respond_remote(
    stream: &mut TcpStream,
    err: &crate::remote::RemoteError,
    request: &Request,
) -> Result<(), NetError> {
    let status = err.status();
    respond_json(
        stream,
        status,
        err.kind(),
        &err.to_string(),
        &request.correlation_headers(),
    )
}
