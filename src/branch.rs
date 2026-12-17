//! 命名 ref 的安全更新：只接受快进，分叉/回退一律拒绝。
//!
//! `Repo::set_ref` 是底层写入口（不判关系，调用方负责语义）；`pull` 只把 HEAD 落到
//! 被拉的提交，不改命名 ref。自动更新要的是第三种：**把某个分支指针往前推**，
//! 且拒绝「静默把别人的工作甩掉」。这里只做判定 + 调用 `set_ref`，不动物化、
//! 不动 HEAD —— ref 是标签，更新它不等于切换工作树。

use crate::hash::Hash;
use crate::repo::{Repo, RepoError};

/// `update_branch` 的三态结果（都是成功；拒绝走 `NonFastForward`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BranchUpdate {
    /// ref 之前不存在，已指向目标。
    Created { to: Hash },
    /// 已经指向目标，没有写任何东西。
    UpToDate { at: Hash },
    /// 快进：旧值 → 新值。
    Advanced { from: Hash, to: Hash },
}

impl BranchUpdate {
    /// 给人看的一行读数。
    pub fn describe(&self, name: &str) -> String {
        match self {
            BranchUpdate::Created { to } => format!("{name} 已创建，指向 {}", to.short()),
            BranchUpdate::UpToDate { at } => format!("{name} 已是最新（{}），未写", at.short()),
            BranchUpdate::Advanced { from, to } => {
                format!("{name} 已快进 {} → {}", from.short(), to.short())
            }
        }
    }
}

/// 把 `name` 移到 `target`：只接受 `target` 是当前 ref 的后代（fast-forward）。
///
/// - 当前 ref 不存在：创建；
/// - 已指向 target：no-op（不写事件）；
/// - 当前是 target 的祖先：快进；
/// - 回退（target 是祖先）或分叉：`RepoError::NonFastForward`，显式拒绝。
pub fn update_branch(
    repo: &mut Repo,
    name: &str,
    target: &Hash,
) -> Result<BranchUpdate, RepoError> {
    Repo::validate_ref(name)?;
    repo.commit_at(target)?; // 目标必须是库里读得出来的提交，别把 ref 指到空气上
    let Some(current) = repo.ref_commit(name)? else {
        repo.set_ref(name, target)?;
        return Ok(BranchUpdate::Created { to: *target });
    };
    if current == *target {
        return Ok(BranchUpdate::UpToDate { at: current });
    }
    let base = repo.merge_base(&current, target)?;
    if base != Some(current) {
        return Err(RepoError::NonFastForward {
            name: name.to_string(),
            current: current.short(),
            incoming: target.short(),
            kind: crate::repo::classify_non_fast_forward(base, *target),
        });
    }
    repo.set_ref(name, target)?;
    Ok(BranchUpdate::Advanced {
        from: current,
        to: *target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::ClaimSpec;
    use crate::repo::CommitRequest;
    use std::collections::BTreeMap;

    fn temp(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("trit-vcs-branch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn commit(repo: &mut Repo, files: &[(&str, &str)], parent: Option<Hash>, now: u64) -> Hash {
        let map: BTreeMap<String, Vec<u8>> = files
            .iter()
            .map(|(path, body)| (path.to_string(), body.as_bytes().to_vec()))
            .collect();
        repo.stage(&map, now).unwrap();
        let paths: Vec<String> = map.keys().cloned().collect();
        repo.commit(CommitRequest {
            message: format!("c{now}"),
            session: "qoder:branch".to_string(),
            claims: vec![ClaimSpec {
                id: format!("c{now}"),
                owner: "qoder:branch".to_string(),
                paths,
                acquired_at: 1,
                expires_at: u64::MAX / 2,
            }],
            parents_override: parent.map(|id| vec![id]),
            now_secs: now,
            ..Default::default()
        })
        .unwrap()
        .id
    }

    #[test]
    fn creates_ref_when_missing() {
        let root = temp("create");
        let mut repo = Repo::init(&root).unwrap();
        let c1 = commit(&mut repo, &[("a.txt", "1")], None, 1_000);
        let out = update_branch(&mut repo, "main", &c1).unwrap();
        assert_eq!(out, BranchUpdate::Created { to: c1 });
        assert_eq!(repo.ref_commit("main").unwrap(), Some(c1));
    }

    #[test]
    fn up_to_date_is_noop() {
        let root = temp("uptodate");
        let mut repo = Repo::init(&root).unwrap();
        let c1 = commit(&mut repo, &[("a.txt", "1")], None, 1_000);
        repo.set_ref("main", &c1).unwrap();
        let before = repo.state_digest().unwrap();
        let out = update_branch(&mut repo, "main", &c1).unwrap();
        assert_eq!(out, BranchUpdate::UpToDate { at: c1 });
        assert_eq!(repo.state_digest().unwrap(), before);
    }

    #[test]
    fn advances_on_fast_forward() {
        let root = temp("ff");
        let mut repo = Repo::init(&root).unwrap();
        let c1 = commit(&mut repo, &[("a.txt", "1")], None, 1_000);
        let c2 = commit(&mut repo, &[("a.txt", "2")], Some(c1), 1_001);
        repo.set_ref("main", &c1).unwrap();
        let out = update_branch(&mut repo, "main", &c2).unwrap();
        assert_eq!(out, BranchUpdate::Advanced { from: c1, to: c2 });
        assert_eq!(repo.ref_commit("main").unwrap(), Some(c2));
    }

    #[test]
    fn refuses_rewind_and_divergence() {
        let root = temp("refuse");
        let mut repo = Repo::init(&root).unwrap();
        let base = commit(&mut repo, &[("a.txt", "0")], None, 1_000);
        let ours = commit(&mut repo, &[("a.txt", "ours")], Some(base), 1_001);
        let theirs = commit(&mut repo, &[("a.txt", "theirs")], Some(base), 1_002);
        repo.set_ref("main", &ours).unwrap();

        // 回退：目标是当前值的祖先 ⇒ behind
        let err = update_branch(&mut repo, "main", &base).unwrap_err();
        assert!(matches!(
            err,
            RepoError::NonFastForward {
                kind: crate::repo::NonFastForwardKind::Behind,
                ..
            }
        ));
        assert_eq!(repo.ref_commit("main").unwrap(), Some(ours));

        // 分叉：互不为祖先 ⇒ diverged
        let err = update_branch(&mut repo, "main", &theirs).unwrap_err();
        assert!(matches!(
            err,
            RepoError::NonFastForward {
                kind: crate::repo::NonFastForwardKind::Diverged,
                ..
            }
        ));
        assert_eq!(repo.ref_commit("main").unwrap(), Some(ours));
    }

    #[test]
    fn rejects_unknown_target() {
        let root = temp("unknown");
        let mut repo = Repo::init(&root).unwrap();
        let bogus = crate::hash::Hash::from_hex(&"00".repeat(32)).unwrap();
        let err = update_branch(&mut repo, "main", &bogus).unwrap_err();
        assert!(matches!(err, RepoError::Store(_)));
        assert_eq!(repo.ref_commit("main").unwrap(), None);
    }
}
