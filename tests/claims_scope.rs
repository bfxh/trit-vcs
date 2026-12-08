//! 认领路径的覆盖关系：尾斜杠不是语义的一部分。
//!
//! 主库 #1174 修的正是这件事 —— 之前 `paths_overlap` 不抹平尾斜杠，`crates/a/`
//! 锁不住 `crates/a/src/lib.rs`，两个执行器可以各拿一条"看起来不同"的认领同时写
//! 同一个文件。本仓 pin 抬到该修正之后，这两条测试钉住新语义与边界。

use std::fs;
use std::path::{Path, PathBuf};

use trit_vcs::claims::{self, ClaimsError, NewClaim};

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("trit-vcs-scope-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn add(central: &Path, id: &str, owner: &str, path: &str, now: u64) -> Result<(), ClaimsError> {
    claims::add(
        central,
        NewClaim {
            id,
            owner,
            paths: vec![path.to_string()],
            ttl_secs: 900,
        },
        now,
    )
    .map(|_| ())
}

#[test]
fn scope_with_trailing_slash_still_covers_child_path() {
    let central = temp("trailing-slash");
    add(&central, "c1", "zcode:z", "crates/a/", 100).unwrap();
    let err = add(&central, "c2", "qoder:s1", "crates/a/src/lib.rs", 200).unwrap_err();
    assert!(
        matches!(err, ClaimsError::Conflict { ref others, .. } if others == &vec!["zcode:z".to_string()]),
        "{err}"
    );
}

#[test]
fn boundary_after_scope_still_requires_a_slash() {
    // 对照组不能误伤：`crates/a` 与 `crates/ab/x.rs` 不重叠（只按 `/` 边界判前缀）。
    let central = temp("sibling");
    add(&central, "c1", "zcode:z", "crates/a", 100).unwrap();
    add(&central, "c2", "qoder:s1", "crates/ab/x.rs", 200).unwrap();
}
