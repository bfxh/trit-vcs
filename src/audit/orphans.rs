//! 只读孤立对象扫描：从 HEAD、refs、staged index 和历史事件/sidecar 算可达闭包，
//! 报告对象库里存在但当前根不可达的对象。这里只读，不删除；名字用“未引用”而不是“垃圾”。
//!
//! 可达闭包覆盖：commit → tree → file_map → chunk；commit 还带 parents、witness、
//! claim_set 和 intent.base；accept/attestation sidecar 带树与基线；delta chunk
//! 还沿 pack 偏移带 base chunk。未知/缺失的引用单独列 `missing`，不混进未引用清单。

use std::collections::{BTreeSet, HashMap};

use serde::Serialize;
use serde_json::Value;

use crate::accept::AcceptReceipt;
use crate::attestation::Attestation;
use crate::hash::Hash;
use crate::model::Commit;
use crate::repo::Repo;
use crate::store::StoreError;

use super::AuditError;

#[derive(Clone, Debug, Serialize)]
pub struct OrphanRoot {
    pub name: String,
    pub id: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct OrphansReport {
    pub ok: bool,
    pub objects: usize,
    pub reachable: usize,
    pub unreferenced: usize,
    pub roots: Vec<OrphanRoot>,
    pub unreferenced_ids: Vec<String>,
    pub missing: Vec<String>,
}

fn mark_ref(
    id: Hash,
    store: &crate::store::Store,
    referenced: &mut BTreeSet<Hash>,
    missing: &mut BTreeSet<Hash>,
) {
    if referenced.insert(id) && !store.has(&id) {
        missing.insert(id);
    }
}

fn payload_hash(payload: &Value, key: &str) -> Option<Hash> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .and_then(Hash::from_hex)
}

/// 标记一个 chunk，并沿 delta 边把仍被它依赖的旧块一起标记：
/// 新增块可以只按 pack 偏移引用 base，索引里看不到这条反向边；
/// 只按 FileMap.chunks 扫描会把 base 误报成孤立对象。
fn mark_chunk(
    mut id: Hash,
    store: &crate::store::Store,
    delta_edges: &HashMap<Hash, Hash>,
    referenced: &mut BTreeSet<Hash>,
    missing: &mut BTreeSet<Hash>,
) {
    loop {
        if !referenced.insert(id) {
            break;
        }
        if !store.has(&id) {
            missing.insert(id);
            break;
        }
        let Some(base) = delta_edges.get(&id) else {
            break;
        };
        id = *base;
    }
}

pub fn scan(repo: &Repo) -> Result<OrphansReport, AuditError> {
    let store = repo.store();
    let all: BTreeSet<Hash> = store.ids().into_iter().collect();
    let delta_edges = store.delta_base_edges();
    let mut referenced = BTreeSet::new();
    let mut expanded = BTreeSet::new();
    let mut missing = BTreeSet::new();
    let mut roots = Vec::new();
    let mut commits = Vec::new();
    let mut trees = Vec::new();
    let mut receipts = Vec::new();
    let mut attestations = Vec::new();

    // 历史事件里引用的对象也是保留根：只从 HEAD/refs/index 出发会把
    // accept 回执、attestation 及其树/块误报成孤立对象。
    for event in repo.journal().events() {
        let payload = &event.payload;
        match event.kind.as_str() {
            "stage" => {
                if let Some(tree) = payload_hash(payload, "tree") {
                    trees.push(tree);
                }
            }
            "commit" => {
                if let Some(commit) = payload_hash(payload, "id") {
                    commits.push(commit);
                }
            }
            "adopt" | "ref" | "pull" | "publish" | "signature" | "force" | "checkout" => {
                if let Some(commit) = payload_hash(payload, "commit") {
                    commits.push(commit);
                }
            }
            "merge" => {
                for key in ["ours", "theirs", "base"] {
                    if let Some(commit) = payload_hash(payload, key) {
                        commits.push(commit);
                    }
                }
                if let Some(tree) = payload_hash(payload, "tree") {
                    trees.push(tree);
                }
            }
            "accept" => {
                if let Some(receipt) = payload_hash(payload, "receipt") {
                    receipts.push(receipt);
                }
            }
            "attestation" => {
                if let Some(attestation) = payload_hash(payload, "attestation") {
                    attestations.push(attestation);
                }
            }
            _ => {}
        }
    }

    while let Some(id) = receipts.pop() {
        if !expanded.insert(id) {
            continue;
        }
        referenced.insert(id);
        match store.get_chunk(&id) {
            Ok(bytes) => {
                let receipt: AcceptReceipt = serde_json::from_slice(&bytes).map_err(|err| {
                    AuditError::Orphans(format!("accept 回执 {} 解析失败: {err}", id.short()))
                })?;
                trees.push(receipt.tree);
                if let Some(base) = receipt.base {
                    trees.push(base);
                }
            }
            Err(StoreError::Missing(_)) => {
                missing.insert(id);
            }
            Err(err) => return Err(err.into()),
        }
    }

    while let Some(id) = attestations.pop() {
        if !expanded.insert(id) {
            continue;
        }
        referenced.insert(id);
        match store.get_chunk(&id) {
            Ok(bytes) => {
                let attestation: Attestation = serde_json::from_slice(&bytes).map_err(|err| {
                    AuditError::Orphans(format!("attestation {} 解析失败: {err}", id.short()))
                })?;
                commits.push(attestation.commit);
                mark_ref(attestation.witness, store, &mut referenced, &mut missing);
                trees.push(attestation.tree);
                if let Some(base) = attestation.base {
                    trees.push(base);
                }
            }
            Err(StoreError::Missing(_)) => {
                missing.insert(id);
            }
            Err(err) => return Err(err.into()),
        }
    }

    if let Some(head) = repo.head()? {
        roots.push(OrphanRoot {
            name: "HEAD".to_string(),
            id: head.to_hex(),
        });
        commits.push(head);
    }
    for (name, id) in repo.list_refs()? {
        roots.push(OrphanRoot {
            name: format!("refs/{name}"),
            id: id.to_hex(),
        });
        commits.push(id);
    }
    if let Some(index) = repo.index()? {
        let tree = Hash::from_hex(&index.tree).ok_or_else(|| {
            AuditError::Orphans(format!("staged index 的树 id 不合法: {}", index.tree))
        })?;
        roots.push(OrphanRoot {
            name: "index".to_string(),
            id: index.tree,
        });
        trees.push(tree);
    }

    while let Some(id) = commits.pop() {
        if !expanded.insert(id) {
            continue;
        }
        referenced.insert(id);
        match store.get_chunk(&id) {
            Ok(bytes) => {
                let commit: Commit = serde_json::from_slice(&bytes).map_err(|err| {
                    AuditError::Orphans(format!("提交 {} 解析失败: {err}", id.short()))
                })?;
                trees.push(commit.tree);
                commits.extend(commit.parents);
                if let Some(witness) = commit.witness {
                    mark_ref(witness, store, &mut referenced, &mut missing);
                }
                if let Some(claim_set) = commit.claim_set {
                    mark_ref(claim_set, store, &mut referenced, &mut missing);
                }
                if let Some(base) = commit.intent.as_ref().and_then(|intent| intent.base) {
                    trees.push(base);
                }
            }
            Err(StoreError::Missing(_)) => {
                missing.insert(id);
            }
            Err(err) => return Err(err.into()),
        }
    }

    while let Some(id) = trees.pop() {
        if !expanded.insert(id) {
            continue;
        }
        referenced.insert(id);
        let entries = match store.tree_entries(&id) {
            Ok(entries) => entries,
            Err(StoreError::Missing(_)) => {
                missing.insert(id);
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        for file_id in entries.values() {
            if !referenced.insert(*file_id) {
                continue;
            }
            match store.file_map(file_id) {
                Ok(map) => {
                    for chunk in map.chunks {
                        mark_chunk(chunk, store, &delta_edges, &mut referenced, &mut missing);
                    }
                }
                Err(StoreError::Missing(_)) => {
                    missing.insert(*file_id);
                }
                Err(err) => return Err(err.into()),
            }
        }
    }

    let unreferenced_ids: Vec<String> = all.difference(&referenced).map(|id| id.to_hex()).collect();
    let unreferenced = unreferenced_ids.len();
    let reachable = referenced.len().saturating_sub(missing.len());
    Ok(OrphansReport {
        ok: missing.is_empty(),
        objects: all.len(),
        reachable,
        unreferenced,
        roots,
        unreferenced_ids,
        missing: missing.iter().map(|id| id.to_hex()).collect(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::*;
    use crate::gate::ClaimSpec;
    use crate::model::Intent;
    use crate::repo::CommitRequest;
    use serde_json::json;

    fn temp(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("trit-vcs-orphans-{tag}-{}", std::process::id()))
    }

    fn seed(tag: &str) -> (PathBuf, Repo) {
        let root = temp(tag);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut repo = Repo::init(&root).unwrap();
        let mut files = BTreeMap::new();
        files.insert("a.txt".to_string(), b"reachable\n".to_vec());
        repo.stage(&files, 1_000).unwrap();
        repo.commit(CommitRequest {
            message: "seed".to_string(),
            session: "audit:test".to_string(),
            claims: vec![ClaimSpec {
                id: "c1".to_string(),
                owner: "audit:test".to_string(),
                paths: vec!["a.txt".to_string()],
                acquired_at: 1,
                expires_at: u64::MAX / 2,
            }],
            now_secs: 1_000,
            ..Default::default()
        })
        .unwrap();
        (root, repo)
    }

    fn realistic_delta(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(if i % 61 == 0 {
                b'\n'
            } else {
                b'a' + (state % 26) as u8
            });
        }
        out
    }

    #[test]
    fn reports_unreferenced_chunk() {
        let (root, repo) = seed("orphan");
        let orphan = repo.store().put_chunk(b"not-referenced").unwrap().0;
        let report = scan(&repo).unwrap();
        assert!(report.ok, "干净对象库不应有 missing");
        assert_eq!(report.unreferenced, 1);
        assert_eq!(report.unreferenced_ids, vec![orphan.to_hex()]);
        assert!(report.reachable > 0);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn staged_index_tree_is_a_root() {
        let (root, repo) = seed("staged");
        let mut files = BTreeMap::new();
        files.insert("b.txt".to_string(), b"staged only\n".to_vec());
        let tree = repo.store().put_tree(&files).unwrap().0;
        // 不调用 repo.stage：避免 stage 事件也把树变成根，测的必须是 index.json 本身。
        let index = crate::repo::Index {
            tree: tree.to_hex(),
            paths: vec!["b.txt".to_string()],
        };
        std::fs::write(
            root.join(crate::repo::DIR).join("index.json"),
            serde_json::to_vec(&index).unwrap(),
        )
        .unwrap();
        let report = scan(&repo).unwrap();
        assert!(report.ok);
        assert_eq!(
            report.unreferenced, 0,
            "staged index 里的树和块必须算可达：{:?}",
            report.unreferenced_ids
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn intent_base_is_a_tree_not_a_commit() {
        let (root, mut repo) = seed("intent");
        let head = repo.head().unwrap().unwrap();
        let parent_tree = repo.commit_at(&head).unwrap().tree;
        let mut files = BTreeMap::new();
        files.insert("b.txt".to_string(), b"intent base\n".to_vec());
        repo.stage(&files, 2_000).unwrap();
        repo.commit(CommitRequest {
            message: "intent".to_string(),
            session: "audit:test".to_string(),
            allow_unclaimed: true,
            intent: Some(Intent {
                goal: "扫描不把 base 当提交".to_string(),
                accept: vec!["true".to_string()],
                base: Some(parent_tree),
            }),
            now_secs: 2_000,
            ..Default::default()
        })
        .unwrap();
        let report = scan(&repo).unwrap();
        assert!(report.ok);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn accept_receipt_in_journal_is_a_retention_root() {
        let (root, mut repo) = seed("accept-root");
        let receipt_id = {
            let store = repo.store();
            let mut files = BTreeMap::new();
            files.insert("receipt-only.txt".to_string(), b"receipt tree\n".to_vec());
            let (tree, _) = store.put_tree(&files).unwrap();
            let receipt = AcceptReceipt {
                schema: 1,
                tree,
                base: None,
                session: "audit:test".to_string(),
                claim_ids: Vec::new(),
                outcomes: Vec::new(),
                passed: true,
                at_secs: 2_000,
                signature: None,
            };
            let bytes = receipt.encode().unwrap();
            store.put_chunk(&bytes).unwrap().0
        };
        repo.journal_mut()
            .append("accept", json!({"receipt": receipt_id.to_hex()}), 2_000)
            .unwrap();
        let report = scan(&repo).unwrap();
        assert!(report.ok, "回执引用对象不应缺失");
        assert_eq!(
            report.unreferenced, 0,
            "回执树/块/回执本身都应可达：{:?}",
            report.unreferenced_ids
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn attestation_in_journal_is_a_retention_root() {
        let (root, mut repo) = seed("attestation-root");
        let (attestation_id, witness) = {
            let store = repo.store();
            let head = repo.head().unwrap().unwrap();
            let tree = repo.commit_at(&head).unwrap().tree;
            let (witness, _) = store.put_chunk(b"witness bytes").unwrap();
            let attestation = Attestation {
                schema: "trit-attestation-v1".to_string(),
                commit: head,
                witness,
                tree,
                base: None,
                key_id: "test-key".to_string(),
                algorithm: "ed25519".to_string(),
                signature: "00".to_string(),
                signed_at_ms: 2_000,
                session: "audit:test".to_string(),
            };
            let bytes = serde_json::to_vec(&attestation).unwrap();
            (store.put_chunk(&bytes).unwrap().0, witness)
        };
        repo.journal_mut()
            .append(
                "attestation",
                json!({"attestation": attestation_id.to_hex()}),
                2_000,
            )
            .unwrap();
        let report = scan(&repo).unwrap();
        assert!(report.ok);
        assert_eq!(
            report.unreferenced, 0,
            "attestation 的 witness 和自身都应可达"
        );
        assert!(!report.unreferenced_ids.contains(&witness.to_hex()));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn delta_base_of_reachable_chunk_is_retained() {
        let root = temp("delta-base");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let repo = Repo::init(&root).unwrap();
        let base = realistic_delta(60_000, 31);
        let (base_map, tree, delta_base) = {
            let store = repo.store();
            let (base_map, _) = store.put_file(&base).unwrap();
            let mut edited = base.clone();
            edited.splice(30_000..30_000, b"-- inserted line --\n".to_vec());
            let (new_map, _) = store.put_file_with_prev(&edited, Some(base_map)).unwrap();
            let entries = BTreeMap::from([("big.txt".to_string(), new_map)]);
            let tree = store
                .put_chunk(&serde_json::to_vec(&entries).unwrap())
                .unwrap()
                .0;
            let edges = store.delta_base_edges();
            let new_chunks = store.file_map(&new_map).unwrap().chunks;
            let delta_base = new_chunks
                .iter()
                .find_map(|chunk| edges.get(chunk).copied())
                .expect("局部修改应产生一个增量基块");
            (base_map, tree, delta_base)
        };
        let index = crate::repo::Index {
            tree: tree.to_hex(),
            paths: vec!["big.txt".to_string()],
        };
        std::fs::write(
            root.join(crate::repo::DIR).join("index.json"),
            serde_json::to_vec(&index).unwrap(),
        )
        .unwrap();
        let report = scan(&repo).unwrap();
        assert!(report.ok);
        assert!(!report.unreferenced_ids.contains(&delta_base.to_hex()));
        assert!(
            report.unreferenced_ids.contains(&base_map.to_hex()),
            "旧文件映射本身可以未引用，但它的 delta 基块不能"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn reports_missing_ref_target() {
        let (root, _) = seed("missing");
        let fake = Hash::of(b"missing-commit");
        let refs = root.join(crate::repo::DIR).join("refs");
        std::fs::create_dir_all(&refs).unwrap();
        std::fs::write(refs.join("broken"), format!("{fake}\n")).unwrap();
        let repo = Repo::open(&root).unwrap();
        let report = scan(&repo).unwrap();
        assert!(!report.ok, "缺失的 ref 目标必须让 ok=false");
        assert!(report.missing.contains(&fake.to_hex()));
        let _ = std::fs::remove_dir_all(root);
    }
}
