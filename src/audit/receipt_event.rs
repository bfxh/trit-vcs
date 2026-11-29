//! `accept` 事件：回执对象存在、id 对得上，带签名时按信任表复验。

use crate::accept::AcceptReceipt;
use crate::journal::Event;
use crate::repo::Repo;

use super::{AuditIssue, parse_hash, push_issue};

pub(super) fn check(repo: &Repo, event: &Event, issues: &mut Vec<AuditIssue>) {
    let Some(receipt) = parse_hash(event.payload.get("receipt")) else {
        push_issue(
            issues,
            "bad_event_payload",
            format!("第 {} 条 accept 事件缺 receipt", event.seq),
        );
        return;
    };
    match repo.store().get_chunk(&receipt) {
        Ok(bytes) => match AcceptReceipt::decode(&bytes) {
            Ok(parsed) => {
                match parsed.id() {
                    Ok(actual) if actual == receipt => {}
                    Ok(actual) => push_issue(
                        issues,
                        "receipt_mismatch",
                        format!(
                            "第 {} 条 accept 回执记录 {receipt}，实际 {actual}",
                            event.seq
                        ),
                    ),
                    Err(err) => push_issue(
                        issues,
                        "receipt_bad",
                        format!("第 {} 条 accept 回执编码失败：{err}", event.seq),
                    ),
                }
                if let Some(signature) = parsed.signature.as_ref() {
                    match repo.keys() {
                        Ok(keys) => match keys.keys.get(&signature.key_id) {
                            Some(entry) => {
                                if let Err(err) = parsed.verify_with_trust(entry) {
                                    push_issue(
                                        issues,
                                        "receipt_signature_bad",
                                        format!(
                                            "第 {} 条 accept 回执签名不成立（{}）：{err}",
                                            event.seq, signature.key_id
                                        ),
                                    );
                                }
                            }
                            None => push_issue(
                                issues,
                                "receipt_signature_bad",
                                format!(
                                    "第 {} 条 accept 回执签名 key {} 不在信任表",
                                    event.seq, signature.key_id
                                ),
                            ),
                        },
                        Err(err) => push_issue(
                            issues,
                            "receipt_signature_bad",
                            format!("第 {} 条 accept 回执签名无法核对信任表：{err}", event.seq),
                        ),
                    }
                }
            }
            Err(err) => push_issue(
                issues,
                "receipt_bad",
                format!("第 {} 条 accept 回执解不开：{err}", event.seq),
            ),
        },
        Err(err) => push_issue(
            issues,
            "receipt_missing",
            format!("第 {} 条 accept 回执对象缺失：{err}", event.seq),
        ),
    }
}
