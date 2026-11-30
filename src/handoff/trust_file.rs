//! `handoff-verify --trust-file` 的外部信任文件格式。
//!
//! 新格式是带版本的 `trit-external-trust-v1` 信封；默认路径仍兼容旧的裸 `keys.json`，
//! 严格入口（`--require-external-trust` / `--require-evidence`）只接受版本化信封。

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

/// 默认解析：版本化信封或旧式裸 `TrustStore`。
pub fn parse_external_trust(bytes: &[u8]) -> Result<TrustStore, HandoffError> {
    parse_value(parse_json(bytes)?, false)
}

/// 严格解析：只接受 `trit-external-trust-v1` 信封，旧式裸文件判红。
pub fn parse_external_trust_strict(bytes: &[u8]) -> Result<TrustStore, HandoffError> {
    parse_value(parse_json(bytes)?, true)
}

fn parse_json(bytes: &[u8]) -> Result<Value, HandoffError> {
    serde_json::from_slice(bytes)
        .map_err(|err| HandoffError::Usage(format!("外部信任文件 JSON: {err}")))
}

fn parse_value(value: Value, require_versioned: bool) -> Result<TrustStore, HandoffError> {
    if value.get("schema").is_none() && value.get("version").is_none() {
        if require_versioned {
            return Err(HandoffError::Usage(
                "严格模式要求 trit-external-trust-v1 信封，拒绝旧式裸 keys.json".to_string(),
            ));
        }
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
