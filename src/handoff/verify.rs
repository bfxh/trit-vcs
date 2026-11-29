//! `handoff` 的离线复核入口：目录包与单文件包共用一套判据。

use std::path::Path;

use crate::handoff_bundle;
use crate::keys::TrustStore;
use crate::repo::Repo;

use super::{HandoffError, PackageFiles, VerifyReport, verify_files};

/// 复核：包内自洽 + （可选）对象库引用都在。
pub fn verify(package: &Path, repo: Option<&Repo>) -> Result<VerifyReport, HandoffError> {
    verify_with_pinned_keys(package, repo, None, None)
}

/// 同 `verify`，但可用调用方钉住的 Ed25519 公钥（hex）验 attestation。
pub fn verify_with_attestation_key(
    package: &Path,
    repo: Option<&Repo>,
    attestation_key: Option<&str>,
) -> Result<VerifyReport, HandoffError> {
    verify_with_pinned_keys(package, repo, attestation_key, None)
}

/// 同 `verify`，attestation 与 accept 回执都可各自用仓外公钥钉住。
pub fn verify_with_pinned_keys(
    package: &Path,
    repo: Option<&Repo>,
    attestation_key: Option<&str>,
    accept_key: Option<&str>,
) -> Result<VerifyReport, HandoffError> {
    let files = if package.is_dir() {
        PackageFiles::Dir(package.to_path_buf())
    } else {
        PackageFiles::Bundle(handoff_bundle::read_file(package)?)
    };
    verify_files(&files, repo, attestation_key, accept_key, None, false)
}

/// 同 `verify`，但用调用方提供的完整外部信任表验 attestation 与回执签名。
///
/// 这条路径不会退回包内 `keys.json`：带签名回执必须按外部表验签，未签名回执直接判红。
pub fn verify_with_trust_store(
    package: &Path,
    repo: Option<&Repo>,
    trust: &TrustStore,
) -> Result<VerifyReport, HandoffError> {
    let files = if package.is_dir() {
        PackageFiles::Dir(package.to_path_buf())
    } else {
        PackageFiles::Bundle(handoff_bundle::read_file(package)?)
    };
    verify_files(&files, repo, None, None, Some(trust), false)
}

/// 严格证据模式：外部信任表之外，包内必须同时带 attestation 与 accept-receipt。
///
/// `accept-receipt` 还必须带签名；签名与角色/吊销都按给定外部信任表核对。
pub fn verify_with_required_evidence(
    package: &Path,
    repo: Option<&Repo>,
    trust: &TrustStore,
) -> Result<VerifyReport, HandoffError> {
    let files = if package.is_dir() {
        PackageFiles::Dir(package.to_path_buf())
    } else {
        PackageFiles::Bundle(handoff_bundle::read_file(package)?)
    };
    verify_files(&files, repo, None, None, Some(trust), true)
}
