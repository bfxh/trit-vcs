//! `handoff` / `handoff-verify`：提交 → 自包含包（目录或单文件 `TVHP`）→ 逐项复核。
//!
//! 包是派生物：不手改、不合并；要更新就重新 `handoff`。`--bundle` 出单文件，`verify` 自动识别两种形态。

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use trit_vcs::handoff::{self, HandoffError};
use trit_vcs::repo::Repo;

use super::{flag, has, positionals, repo_path};

pub(crate) fn handoff_cmd(args: &[String]) -> Result<ExitCode, HandoffError> {
    let ids = positionals(args, &["--repo", "--out"]);
    let Some(id_text) = ids.first() else {
        return Err(HandoffError::Usage(
            "handoff 需要 <提交id> 和 --out <包目录|FILE.tvhp>".to_string(),
        ));
    };
    let Some(out) = flag(args, "--out") else {
        return Err(HandoffError::Usage(
            "handoff 需要 --out <包目录|FILE.tvhp>（单文件加 --bundle）".to_string(),
        ));
    };
    let Some(commit_id) = trit_vcs::Hash::from_hex(id_text) else {
        return Err(HandoffError::Usage(format!(
            "不是合法提交 id（要 64 位 hex）：{id_text}"
        )));
    };
    let repo = Repo::open(repo_path(args))?;
    let report = if has(args, "--bundle") {
        handoff::build_bundle(&repo, &commit_id, Path::new(out))?
    } else {
        handoff::build(&repo, &commit_id, Path::new(out))?
    };
    println!(
        "交接包 {}：commit {}，{} 个部件，包 id {}",
        report.out.display(),
        report.commit.short(),
        report.components,
        report.package_id.short()
    );
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn verify_cmd(args: &[String]) -> Result<ExitCode, HandoffError> {
    let ids = positionals(
        args,
        &[
            "--repo",
            "--attestation-key",
            "--accept-key",
            "--trust-file",
        ],
    );
    let Some(package) = ids.first() else {
        return Err(HandoffError::Usage(
            "handoff-verify 需要 <包目录|FILE.tvhp>".to_string(),
        ));
    };
    let repo = match flag(args, "--repo") {
        Some(_) => Some(Repo::open(repo_path(args))?),
        None => None,
    };
    let attestation_key = flag(args, "--attestation-key");
    let accept_key = flag(args, "--accept-key");
    let require_external_trust = has(args, "--require-external-trust");
    let require_evidence = has(args, "--require-evidence");
    let trust = if let Some(path) = flag(args, "--trust-file") {
        if attestation_key.is_some() || accept_key.is_some() {
            return Err(HandoffError::Usage(
                "--trust-file 不能同时搭配 --attestation-key / --accept-key".to_string(),
            ));
        }
        let bytes = fs::read(path).map_err(|err| {
            HandoffError::TrustFileBad(format!("--trust-file {path}: 读不了: {err}"))
        })?;
        let parsed = if require_external_trust || require_evidence {
            handoff::trust_file::parse_external_trust_strict(&bytes)
        } else {
            handoff::trust_file::parse_external_trust(&bytes)
        };
        Some(parsed.map_err(|err| match err {
            HandoffError::TrustFileBad(detail) => {
                HandoffError::TrustFileBad(format!("--trust-file {path}: {detail}"))
            }
            other => other,
        })?)
    } else {
        None
    };
    if require_evidence && trust.is_none() {
        return Err(HandoffError::Usage(
            "--require-evidence 需要 --trust-file FILE，严格证据模式拒绝只信包内 keys".to_string(),
        ));
    }
    if require_external_trust && trust.is_none() {
        return Err(HandoffError::Usage(
            "--require-external-trust 需要 --trust-file FILE，拒绝退回包内 keys".to_string(),
        ));
    }
    let report = if let Some(trust) = trust.as_ref() {
        if require_evidence {
            handoff::verify_with_required_evidence(Path::new(package), repo.as_ref(), trust)?
        } else {
            handoff::verify_with_trust_store(Path::new(package), repo.as_ref(), trust)?
        }
    } else {
        handoff::verify_with_pinned_keys(
            Path::new(package),
            repo.as_ref(),
            attestation_key,
            accept_key,
        )?
    };
    println!(
        "OK 交接包 {}：commit {}，{} 个部件，{} 个被引用对象，包 id {}",
        package,
        report.commit.short(),
        report.components,
        report.objects,
        report.package_id.short()
    );
    Ok(ExitCode::SUCCESS)
}
