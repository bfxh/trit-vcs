//! 分支维度授权：按 token 配置 allow/deny 通配模式，deny 永远优先。
//!
//! 模式只允许 ASCII 字母数字与 `. _ - * ?`；`*` 匹配任意长度，`?` 匹配单个字符。
//! 空 allow 且空 deny 表示兼容旧行为（不限制）；仅空 allow 未配任何模式也放行。

pub fn valid_ref_pattern(pattern: &str) -> bool {
    !pattern.is_empty()
        && pattern.len() <= 64
        && pattern
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '*' | '?'))
}

fn glob_match(pattern: &str, name: &str) -> bool {
    let (p, n) = (pattern.as_bytes(), name.as_bytes());
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = ni;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// 判断某个 ref 是否在 token 的授权范围内；deny 命中即拒绝，allow 为空不限制。
pub fn ref_allowed(allow: &[String], deny: &[String], name: &str) -> bool {
    if deny.iter().any(|pattern| glob_match(pattern, name)) {
        return false;
    }
    allow.is_empty() || allow.iter().any(|pattern| glob_match(pattern, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterns(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn patterns_are_tightly_scoped() {
        assert!(valid_ref_pattern("main"));
        assert!(valid_ref_pattern("release-*"));
        assert!(valid_ref_pattern("dev-?-*"));
        for bad in ["", "a/b", "a b", "a,b", "a|b", "*".repeat(65).as_str()] {
            assert!(!valid_ref_pattern(bad), "应拒绝：{bad:?}");
        }
    }

    #[test]
    fn glob_handles_star_question_and_literals() {
        assert!(glob_match("main", "main"));
        assert!(!glob_match("main", "main2"));
        assert!(glob_match("release-*", "release-v1"));
        assert!(glob_match("dev-?-*", "dev-a-1"));
        assert!(!glob_match("dev-?-*", "dev-aa-1"));
        assert!(glob_match("*-*", "a-b"));
        assert!(glob_match("*", "anything"));
    }

    #[test]
    fn empty_restrictions_allow_legacy_tokens() {
        assert!(ref_allowed(&[], &[], "main"));
    }

    #[test]
    fn allow_list_limits_writable_refs() {
        let allow = patterns(&["main", "release-*"]);
        assert!(ref_allowed(&allow, &[], "main"));
        assert!(ref_allowed(&allow, &[], "release-1"));
        assert!(!ref_allowed(&allow, &[], "dev"));
    }

    #[test]
    fn deny_beats_allow() {
        let allow = patterns(&["release-*"]);
        let deny = patterns(&["release-secret"]);
        assert!(ref_allowed(&allow, &deny, "release-1"));
        assert!(!ref_allowed(&allow, &deny, "release-secret"));
    }
}
