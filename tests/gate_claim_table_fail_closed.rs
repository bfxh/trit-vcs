//! 认领表**自身**不合法时必须 fail-closed：上游 `ClaimStore::from_claims` 在 2026-12-06
//! 的拆仓版本里收紧了校验（并新增必填的 `next_fencing`），这里钉住"再严也不许放行"这条边。
//!
//! 判据只有一句：只要恢复出来的表不合法，即使自己的路径确实在表里，也只能给 `Unclaimed`
//! （默认拒），不能因为"看起来有认领"就 `Allowed`。

use trit_vcs::gate::{ClaimSpec, Verdict, check};

fn spec(id: &str, owner: &str, paths: &[&str], acquired_at: u64, expires_at: u64) -> ClaimSpec {
    ClaimSpec {
        id: id.to_string(),
        owner: owner.to_string(),
        paths: paths.iter().map(|p| p.to_string()).collect(),
        acquired_at,
        expires_at,
    }
}

#[test]
fn invalid_tables_fail_closed() {
    let paths = vec!["src/gate.rs".to_string()];
    let cases = [
        (spec("   ", "qoder:s1", &["src"], 1, 100), "空 id"),
        (spec("c1", "   ", &["src"], 1, 100), "空 owner"),
        (spec("c1", "qoder:s1", &["src"], 100, 100), "时间区间倒置"),
    ];
    for (claim, why) in cases {
        assert_eq!(
            check(&[claim], "qoder:s1", &paths, 50),
            Verdict::Unclaimed,
            "{why} 的认领表不许放行"
        );
    }
}

#[test]
fn valid_own_claim_still_allows() {
    // 对照组：表合法时同一入口必须放行，否则上面的断言可以靠"永远 Unclaimed"蒙过去。
    let claims = [spec("c1", "qoder:s1", &["src"], 1, 100)];
    let paths = vec!["src/gate.rs".to_string()];
    assert_eq!(check(&claims, "qoder:s1", &paths, 50), Verdict::Allowed);
}
