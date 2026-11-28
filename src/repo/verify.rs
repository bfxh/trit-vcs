//! 仓级体检：对象/提交/证据层，以及默认叠加的审计对账。

use super::{Repo, RepoError};
use crate::hash::Hash;
use crate::witness;

impl Repo {
    /// 全仓体检：对象内容 + HEAD 可达性 + 审计对账。
    ///
    /// 库面默认也做 `audit::status` 的对账，避免调用方拿到“对象库绿、日志缺页”的
    /// 假绿。只需要对象/提交体检的底层调用请显式用 [`Repo::verify_objects`]。
    pub fn verify(&self) -> Result<VerifyReport, RepoError> {
        let report = self.verify_objects()?;
        let audit = crate::audit::status(self)
            .map_err(|err| RepoError::AuditFailed(format!("审计对账读不出来：{err}")))?;
        let mut failures: Vec<String> = audit
            .issues
            .iter()
            .map(|issue| format!("{}：{}", issue.kind, issue.detail))
            .collect();
        if audit.open_ops > 0 {
            failures.push(format!(
                "open_ops：{} 个操作只有 op_begin、没有 op_result",
                audit.open_ops
            ));
        }
        if !audit.ok || !failures.is_empty() {
            if failures.is_empty() {
                failures.push("审计报告判红但未给出原因".to_string());
            }
            return Err(RepoError::AuditFailed(failures.join("；")));
        }
        Ok(report)
    }

    /// 只查对象库、提交图和证据对象；不做 journal/refs/claims/policy 对账。
    /// 正常调用请用 [`Repo::verify`]；这里保留给需要分开跑两层检查的审计入口。
    pub fn verify_objects(&self) -> Result<VerifyReport, RepoError> {
        let events = self.journal.events().len();
        let checked = self.store.fsck().map_err(|bad| {
            RepoError::BadHead(format!(
                "对象库体检失败（{} 处）：{}",
                bad.len(),
                bad.join("；")
            ))
        })?;
        let commits = self.log_all()?;
        let mut witnessed = 0usize;
        let mut claim_sets = 0usize;
        let mut receipts = 0usize;
        for (id, commit) in &commits {
            if let Some(digest) = commit.claim_set {
                claim_sets += 1;
                let bytes = self.store.get_chunk(&digest)?;
                let set = crate::claims::ClaimSet::decode(&bytes).map_err(|e| {
                    RepoError::BadHead(format!("提交 {} 的 claim_set 不成立：{e}", id.short()))
                })?;
                let actual = set
                    .id()
                    .map_err(|e| RepoError::BadHead(format!("claim_set 编码失败：{e}")))?;
                if actual != digest {
                    return Err(RepoError::BadHead(format!(
                        "提交 {} 的 claim_set 摘要对不上：记录 {digest}，实际 {actual}",
                        id.short()
                    )));
                }
            }
            let Some(digest) = commit.witness else {
                continue;
            };
            witnessed += 1;
            let bytes = self.store.get_chunk(&digest)?;
            let parsed = witness::verify(&bytes, commit.tree).map_err(|e| {
                RepoError::BadHead(format!("提交 {} 的 witness 不成立：{e}", id.short()))
            })?;
            let base = match commit.parents.first() {
                Some(parent) => Some(self.commit_at(parent)?.tree),
                None => None,
            };
            parsed.check_base(base).map_err(|e| {
                RepoError::BadHead(format!("提交 {} 的 witness 父树不成立：{e}", id.short()))
            })?;
            parsed.check_passed().map_err(|e| {
                RepoError::BadHead(format!("提交 {} 的 witness 不可用：{e}", id.short()))
            })?;
        }
        for event in self.journal.events() {
            if event.kind != "accept" {
                continue;
            }
            let Some(digest) = event
                .payload
                .get("receipt")
                .and_then(|value| value.as_str())
                .and_then(Hash::from_hex)
            else {
                return Err(RepoError::BadHead(format!(
                    "第 {} 条 accept 事件缺 receipt 摘要",
                    event.seq
                )));
            };
            receipts += 1;
            let bytes = self.store.get_chunk(&digest)?;
            let receipt = crate::accept::AcceptReceipt::decode(&bytes).map_err(|e| {
                RepoError::BadHead(format!("第 {} 条 accept 回执解不开：{e}", event.seq))
            })?;
            let actual = receipt
                .id()
                .map_err(|e| RepoError::BadHead(format!("accept 回执编码失败：{e}")))?;
            if actual != digest {
                return Err(RepoError::BadHead(format!(
                    "第 {} 条 accept 回执摘要对不上：记录 {digest}，实际 {actual}",
                    event.seq
                )));
            }
        }
        Ok(VerifyReport {
            events,
            objects: checked,
            commits: commits.len(),
            witnessed,
            claim_sets,
            receipts,
            head: commits.first().map(|(id, _)| id.to_hex()),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub events: usize,
    pub objects: usize,
    pub commits: usize,
    pub witnessed: usize,
    pub claim_sets: usize,
    pub receipts: usize,
    pub head: Option<String>,
}
