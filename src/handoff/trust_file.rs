//! `handoff-verify --trust-file` 的外部信任文件格式。
//!
//! 新格式是带版本的 `trit-external-trust-v1` 信封；旧的裸 `keys.json` 仍按原样接收，
//! 但一旦出现 `schema`/`version` 字段，就必须是完整信封，未知 schema/version 直接拒绝。

use serde::Deserialize;
use serde_json::Value;

use crate::keys::TrustStore;

use super::HandoffError;

pub const SCHEMA: &str = "trit-external-trust-v1";
pub const VERSION: u32 = 1;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalTrustFile {
    schema: String,
    version: u32,
    trust: TrustStore,
}

/// 解析外部信任文件字节：版本化信封或旧式裸 `TrustStore`。
pub fn parse_external_trust(bytes: &[u8]) -> Result<TrustStore, HandoffError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|err| HandoffError::Usage(format!("外部信任文件 JSON: {err}")))?;
    if value.get("schema").is_none() && value.get("version").is_none() {
        return serde_json::from_value(value)
            .map_err(|err| HandoffError::Usage(format!("旧式 keys.json: {err}")));
    }
    let file: ExternalTrustFile = serde_json::from_value(value)
        .map_err(|err| HandoffError::Usage(format!("外部信任文件不是 v1 信封: {err}")))?;
    if file.schema != SCHEMA {
        return Err(HandoffError::Usage(format!(
            "外部信任文件 schema 不支持: {}（要 {SCHEMA}）",
            file.schema
        )));
    }
    if file.version != VERSION {
        return Err(HandoffError::Usage(format!(
            "外部信任文件版本不支持: {}（要 {VERSION}）",
            file.version
        )));
    }
    Ok(file.trust)
}
