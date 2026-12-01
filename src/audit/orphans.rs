//! 只读孤立对象扫描：从 HEAD、refs 和 staged index 算可达闭包，报告对象库里
//! 存在但当前根不可达的对象。这里只读，不删除；名字用“未引用”而不是“垃圾”。
//!
//! 可达闭包覆盖：commit → tree → file_map → chunk；commit 还带 parents、witness、
//! claim_set 和 intent.base。未知/缺失的引用单独列 `missing`，不混进未引用清单。

use std::collections::BTreeSet;

use serde::Serialize;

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

pub fn scan(repo: &Repo) -> Result<OrphansReport, AuditError> {
    let store = repo.store();
    let all: BTreeSet<Hash> = store.ids().into_iter().collect();
    let mut referenced = BTreeSet::new();
    let mut missing = BTreeSet::new();
    let mut roots = Vec::new();
    let mut commits = Vec::new();
    let mut trees = Vec::new();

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
        if !referenced.insert(id) {
            continue;
        }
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
        if !referenced.insert(id) {
            continue;
        }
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
                        if referenced.insert(chunk) && !store.has(&chunk) {
                            missing.insert(chunk);
                        }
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
        let (root, mut repo) = seed("staged");
        let mut files = BTreeMap::new();
        files.insert("b.txt".to_string(), b"staged only\n".to_vec());
        repo.stage(&files, 2_000).unwrap();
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
