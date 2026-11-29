//! 交接包里的签名见证：把 keys.json 与提交的 attestation sidecar 一起搬走，离线复算绑定并验签。

use crate::attestation::{Attestation, EVENT_KIND};
use crate::hash::Hash;
use crate::keys::{TrustEntry, TrustStore, public_key_id};
use crate::model::Commit;
use crate::repo::Repo;
use crate::signing::public_key_bytes;
use crate::witness;

use super::{
    Component, HandoffError, Manifest, PackageFiles, Piece, collect_component, find_named,
    find_one, read_component,
};

pub(super) fn require_strict_components(manifest: &Manifest) -> Result<(), HandoffError> {
    for kind in ["attestation", "accept-receipt"] {
        if !manifest
            .components
            .iter()
            .any(|component| component.kind == kind)
        {
            return Err(HandoffError::Manifest(format!(
                "严格证据模式：包内缺 {kind} 部件"
            )));
        }
    }
    Ok(())
}

pub(super) fn collect(
    repo: &Repo,
    commit_id: &Hash,
    pieces: &mut Vec<(Component, Vec<u8>)>,
) -> Result<(), HandoffError> {
    let keys = repo.keys()?;
    let keys_bytes = serde_json::to_vec_pretty(&keys)?;
    collect_component(
        pieces,
        Piece {
            name: "keys".to_string(),
            kind: "keys",
            object: Hash::of(&keys_bytes),
            rel: "keys.json".to_string(),
            bytes: &keys_bytes,
            source: "keys.json".to_string(),
        },
    );

    let mut found = false;
    for event in repo.journal().events() {
        if event.kind != EVENT_KIND {
            continue;
        }
        if event.payload.get("commit").and_then(|value| value.as_str())
            != Some(commit_id.to_hex().as_str())
        {
            continue;
        }
        if found {
            return Err(HandoffError::Manifest(
                "同一提交有多个 attestation 事件".to_string(),
            ));
        }
        let digest = event
            .payload
            .get("attestation")
            .and_then(|value| value.as_str())
            .and_then(Hash::from_hex)
            .ok_or_else(|| {
                HandoffError::Manifest(format!("attestation 事件 {} 缺摘要", event.seq))
            })?;
        let bytes = repo.store().get_chunk(&digest)?;
        collect_component(
            pieces,
            Piece {
                name: "attestation".to_string(),
                kind: "attestation",
                object: digest,
                rel: format!("objects/{}.json", digest.to_hex()),
                bytes: &bytes,
                source: format!("attestation 事件 {}", event.seq),
            },
        );
        found = true;
    }
    Ok(())
}

pub(super) fn package_keys(
    files: &PackageFiles,
    manifest: &Manifest,
) -> Result<Option<TrustStore>, HandoffError> {
    if manifest.components.iter().any(|c| c.kind == "keys") {
        let component = find_one(manifest, "keys")?;
        Ok(Some(
            serde_json::from_slice::<TrustStore>(&read_component(files, component)?)
                .map_err(|err| HandoffError::Manifest(format!("keys.json: {err}")))?,
        ))
    } else {
        Ok(None)
    }
}

fn official_package_entry<'a>(
    trust: &'a TrustStore,
    attestation: &Attestation,
) -> Result<&'a TrustEntry, HandoffError> {
    trust.keys.get(&attestation.key_id).ok_or_else(|| {
        HandoffError::Manifest(format!(
            "attestation key {} 不在包内信任表",
            attestation.key_id
        ))
    })
}

fn verified_public<'a>(
    entry: &'a TrustEntry,
    attestation: &Attestation,
    source: &str,
) -> Result<&'a str, HandoffError> {
    let public = entry.public_key.as_deref().ok_or_else(|| {
        HandoffError::Manifest(format!(
            "{}：attestation key {} 没有公钥",
            source, attestation.key_id
        ))
    })?;
    if public_key_id(&public_key_bytes(public)?) != attestation.key_id {
        return Err(HandoffError::Manifest(format!(
            "{}：attestation key_id {} 与公钥指纹不符",
            source, attestation.key_id
        )));
    }
    if attestation.signed_at_ms < entry.added_at_ms {
        return Err(HandoffError::Manifest(format!(
            "{}：attestation 签名时间早于 key {} 加入",
            source, attestation.key_id
        )));
    }
    if entry
        .revoked_at_ms
        .is_some_and(|at| attestation.signed_at_ms > at)
    {
        return Err(HandoffError::Manifest(format!(
            "{}：attestation 签名时 key {} 已吊销",
            source, attestation.key_id
        )));
    }
    if !matches!(entry.role.as_str(), "author" | "auditor" | "release") {
        return Err(HandoffError::Manifest(format!(
            "{}：attestation key {} 的角色不能签见证",
            source, attestation.key_id
        )));
    }
    Ok(public)
}

pub(super) fn verify(
    files: &PackageFiles,
    manifest: &Manifest,
    commit_id: &Hash,
    commit: &Commit,
    parent_tree_ids: &[Hash],
    attestation_key: Option<&str>,
    external_trust: Option<&TrustStore>,
) -> Result<(), HandoffError> {
    let keys = package_keys(files, manifest)?;

    let witness_bytes = match commit.witness {
        Some(digest) => {
            let component = find_named(manifest, "witness")?;
            if component.object != digest.to_hex() {
                return Err(HandoffError::Manifest(format!(
                    "witness 清单对象 {} != commit.witness {}",
                    component.object,
                    digest.to_hex()
                )));
            }
            let bytes = read_component(files, component)?;
            let parsed = witness::verify(&bytes, commit.tree)
                .map_err(|err| HandoffError::Commit(format!("witness 不成立: {err}")))?;
            parsed
                .check_base(parent_tree_ids.first().copied())
                .map_err(|err| HandoffError::Commit(format!("witness 父树不成立: {err}")))?;
            parsed
                .check_passed()
                .map_err(|err| HandoffError::Commit(format!("witness 不可用: {err}")))?;
            Some(bytes)
        }
        None => {
            if manifest.components.iter().any(|c| c.kind == "witness") {
                return Err(HandoffError::Manifest(
                    "commit 没有 witness，包里却带 witness 部件".to_string(),
                ));
            }
            None
        }
    };

    let attestations: Vec<_> = manifest
        .components
        .iter()
        .filter(|component| component.kind == "attestation")
        .collect();
    if attestations.len() > 1 {
        return Err(HandoffError::Manifest(
            "包里带多个 attestation 部件".to_string(),
        ));
    }
    let Some(component) = attestations.first() else {
        return Ok(());
    };
    let witness_bytes = witness_bytes.ok_or_else(|| {
        HandoffError::Manifest("commit 没有 witness，却带 attestation 部件".to_string())
    })?;
    let bytes = read_component(files, component)?;
    let attestation: Attestation = serde_json::from_slice(&bytes).map_err(|err| {
        HandoffError::Manifest(format!("{} 不是 Attestation: {err}", component.name))
    })?;
    if Hash::of(&bytes).to_hex() != component.object {
        return Err(HandoffError::HashMismatch(format!(
            "{}: attestation 字节 hash 与清单不符",
            component.name
        )));
    }
    let trust = external_trust.or(keys.as_ref()).ok_or_else(|| {
        HandoffError::Manifest("带 attestation 的包缺 keys.json 且未提供外部信任表".to_string())
    })?;
    let public = if let Some(trust) = external_trust {
        let entry = trust.keys.get(&attestation.key_id).ok_or_else(|| {
            HandoffError::Manifest(format!(
                "attestation key {} 不在外部信任表",
                attestation.key_id
            ))
        })?;
        verified_public(entry, &attestation, "外部信任表")?
    } else if let Some(trusted) = attestation_key {
        let bytes = public_key_bytes(trusted)?;
        if public_key_id(&bytes) != attestation.key_id {
            return Err(HandoffError::Manifest(format!(
                "钉住公钥指纹与 attestation key {} 不符",
                attestation.key_id
            )));
        }
        trusted
    } else {
        let entry = official_package_entry(trust, &attestation)?;
        verified_public(entry, &attestation, "包内信任表")?
    };
    attestation
        .verify(
            public,
            commit_id,
            commit,
            parent_tree_ids.first().copied(),
            &witness_bytes,
        )
        .map_err(|err| HandoffError::Commit(format!("attestation 不成立: {err}")))?;
    Ok(())
}
