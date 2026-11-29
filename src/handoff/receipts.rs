//! 交接包里的判据回执：只搬与目标树/第一父树匹配的 accept 结果，并在离线复核时重新绑树。

use std::collections::BTreeSet;

use crate::accept::AcceptReceipt;
use crate::hash::Hash;
use crate::model::Commit;
use crate::repo::Repo;

use super::{
    Component, HandoffError, Manifest, PackageFiles, Piece, collect_component, read_component,
};

pub(super) fn collect(
    repo: &Repo,
    commit: &Commit,
    parent_tree_ids: &[Hash],
    pieces: &mut Vec<(Component, Vec<u8>)>,
) -> Result<(), HandoffError> {
    let expected_base = parent_tree_ids.first().copied();
    let mut seen: BTreeSet<Hash> = BTreeSet::new();
    for event in repo.journal().events() {
        if event.kind != "accept" {
            continue;
        }
        let Some(tree) = event
            .payload
            .get("tree")
            .and_then(|value| value.as_str())
            .and_then(Hash::from_hex)
        else {
            continue;
        };
        if tree != commit.tree {
            continue;
        }
        let base = event
            .payload
            .get("base")
            .and_then(|value| value.as_str())
            .and_then(Hash::from_hex);
        if base != expected_base {
            continue;
        }
        let receipt = event
            .payload
            .get("receipt")
            .and_then(|value| value.as_str())
            .and_then(Hash::from_hex)
            .ok_or_else(|| {
                HandoffError::Manifest(format!("accept 事件 {} 缺 receipt 摘要", event.seq))
            })?;
        if !seen.insert(receipt) {
            continue;
        }
        let bytes = repo.store().get_chunk(&receipt)?;
        collect_component(
            pieces,
            Piece {
                name: format!("accept:{}", event.seq),
                kind: "accept-receipt",
                object: receipt,
                rel: format!("objects/{}.json", receipt.to_hex()),
                bytes: &bytes,
                source: format!("accept 事件 {}", event.seq),
            },
        );
    }
    Ok(())
}

pub(super) fn verify(
    files: &PackageFiles,
    manifest: &Manifest,
    commit: &Commit,
    parent_tree_ids: &[Hash],
) -> Result<(), HandoffError> {
    let expected_base = parent_tree_ids.first().copied();
    for component in manifest
        .components
        .iter()
        .filter(|component| component.kind == "accept-receipt")
    {
        let bytes = read_component(files, component)?;
        let receipt = AcceptReceipt::decode(&bytes).map_err(|err| {
            HandoffError::Manifest(format!("{} 不是 AcceptReceipt: {err}", component.name))
        })?;
        let actual = receipt.id().map_err(|err| {
            HandoffError::Manifest(format!("{} 回执编码失败: {err}", component.name))
        })?;
        if actual.to_hex() != component.object {
            return Err(HandoffError::Manifest(format!(
                "{} 回执 id {} != 清单 object {}",
                component.name,
                actual.to_hex(),
                component.object
            )));
        }
        if receipt.tree != commit.tree || receipt.base != expected_base {
            return Err(HandoffError::Manifest(format!(
                "{} 回执绑定的树/父树与 commit 不符",
                component.name
            )));
        }
    }
    Ok(())
}
