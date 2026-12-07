//! `trit-vcs` 命令行：init / add / commit / log / verify / stats。
//!
//! 默认行为就是产品立场：**没有在效认领覆盖的提交会被拒绝**；要放行必须显式
//! `--allow-unclaimed`，并会被记进哈希链（不是静默）。

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use trit_vcs::gate::Verdict;
use trit_vcs::merge;
use trit_vcs::repo::CommitFilter;
use trit_vcs::repo::Repo;
use trit_vcs::witness::{RunOutput, Witness};
use trit_vcs::worktree;

mod accept_cli;
mod attest_cli;
mod audit_bundle_cli;
mod audit_cli;
mod bridge;
mod central_sync;
mod checkout_cli;
mod claims_cli;
mod cli_args;
mod cli_fail;
mod external_anchor_cli;
mod handoff_cli;
mod key_cli;
mod mcp_serve;
mod policy_cli;
mod query;
mod remote_cli;
mod sparse_cli;
mod transport;
mod verdict;
mod verify_cli;
use cli_args::{collect, commit_request, current_tree};
use verdict::{fail_err, fail_repo};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn usage() -> ExitCode {
    eprintln!(
        "用法：\n  \
         trit-vcs init [--repo PATH]\n  \
         trit-vcs add <文件>... [--repo PATH]\n  \
         trit-vcs commit -m <说明> --owner <宿主:会话id> [--claims FILE] [--evidence 文本]... \n                   \
         [--tag 标签]... [--witness FILE] [--goal 目标] [--accept 判据]... [--allow-unclaimed] [--dry-run] [--sign-key FILE] [--json] [--repo PATH]\n  \
         trit-vcs preflight -m <说明> --owner <宿主:会话id> [同 commit 的参数] [--budget N] [--json] [--repo PATH]\n   [--verify-accept --claims FILE [--accept-timeout 秒] [--accept-sign-key FILE]]\
         trit-vcs witness [--out FILE] [--repo PATH] -- <命令>...\n  \
         trit-vcs attest <提交id> --witness FILE --key-file FILE --owner <宿主:会话id> [--json] [--repo PATH]\n  \
         trit-vcs admit <提交id> --witness FILE [--signed] [--repo PATH]\n   [--verify-accept --claims FILE]\
         trit-vcs export <树id> --out FILE [--prefix DIR] [--dest REPO] [--repo SRC]\n  \
         trit-vcs import <包文件> [--repo DEST]\n  \
         trit-vcs publish <ref> --central PATH [--commit ID] [--force] [--repo SRC]\n  \
         trit-vcs publish <ref> --remote http://host:port --token-file FILE [--commit ID] [--repo SRC]\n  \
         trit-vcs pull <ref> --central PATH [--prefix DIR] [--force] [--repo DEST]\n  \
         trit-vcs pull <ref> --remote http://host:port --token-file FILE [--prefix DIR] [--repo DEST]\n  \
         trit-vcs view <ref> --remote http://host:port --token-file FILE [--json] [--expect-view-key KEY_ID]\n  \
         trit-vcs serve --dir PATH [--bind 127.0.0.1:7878] [--actor PRINCIPAL] --token-file FILE [--view-key FILE] [--max-body-mb N] [--max-object-mb N] [--max-conn N] [--read-timeout 秒]\n  \
         trit-vcs git-export <git目录> [--map FILE] [--first-parent] [--repo PATH]\n  \
         trit-vcs mcp [--repo PATH]\n  \
         trit-vcs git-import <git目录> [--map FILE] [--first-parent] [--repo PATH]\n  \
         trit-vcs merge <ours提交> <theirs提交> [--base <提交>] [--json] [--repo PATH]\n  \
         trit-vcs branch update <ref名> <提交id> [--json] [--repo PATH]\n  \
         trit-vcs handoff <提交id> --out <包目录|FILE.tvhp> [--bundle] [--repo PATH]\n  \
         trit-vcs handoff-verify <包目录|FILE.tvhp> [--attestation-key HEX] [--accept-key HEX] [--trust-file FILE] [--require-external-trust] [--require-evidence] [--repo PATH]\n  \
         trit-vcs status [--prefix DIR] [--json] [--budget N] [--repo PATH]\n  \
         trit-vcs sparse [--json] [--repo PATH]\n  \
         trit-vcs sparse --clear [--repo PATH]\n  \
         trit-vcs claims add --central PATH --id ID --owner <宿主:会话id> --path P... [--ttl 秒] [--sign-key FILE]\n  \
         trit-vcs claims release --central PATH --id ID --owner <宿主:会话id> [--sign-key FILE]\n  \
         trit-vcs claims list --central PATH [--all] [--json]\n  \
         trit-vcs claims export --central PATH --out FILE\n  \
         trit-vcs policy [--json] [--repo PATH]\n  \
         trit-vcs policy set --owner <宿主:会话id> [--require-witness] [--require-intent] [--require-signed-claims] [--require-signed-witness] [--json] [--repo PATH]\n  \
         trit-vcs key [list] [--json] [--repo PATH]\n  \
         trit-vcs key add --key-id <指纹> --principal <主体> [--role author|auditor|release|reader] --owner <宿主:会话id> [--json] [--repo PATH]\n  \
         trit-vcs key revoke --key-id <指纹> --reason <原因> --owner <宿主:会话id> [--json] [--repo PATH]\n  \
         trit-vcs checkout <提交id> [--prefix DIR] [--force] [--repo PATH]\n  \
         trit-vcs log [--all] [--json] [--budget N] [--tag T] [--evidence 文本] [--session S] [--grep 文本] [--repo PATH]\n  \
         trit-vcs where <路径/测试/标签> --techmap FILE [--json]\n  \
         trit-vcs tests <路径/测试/标签> --techmap FILE\n  \
         trit-vcs explain <提交id> [--techmap FILE] [--json] [--repo PATH]\n  \
         trit-vcs verify [--repo PATH]\n  \
         trit-vcs audit [status|verify|reconcile] [--anchor FILE] [--json] [--repo PATH]\n  \
         trit-vcs audit orphans [--json] [--repo PATH]\n  \
         trit-vcs audit checkpoint --key-file <私钥文件> --owner <宿主:会话id> [--json] [--repo PATH]\n  \
         trit-vcs audit proof --checkpoint <seq> --event <seq> [--json] [--repo PATH]\n  \
         trit-vcs audit consistency --from <seq> --to <seq> [--out FILE] [--json] [--repo PATH]\n  \
         trit-vcs audit verify-consistency --from <seq> --to <seq> --proof FILE [--json] [--repo PATH]\n  \
         trit-vcs audit anchor --checkpoint <seq> --out FILE [--json] [--repo PATH]\n  \
         trit-vcs audit verify-anchor --anchor FILE [--json] [--repo PATH]\n  \
         trit-vcs audit external-anchor --checkpoint <seq> --key-file <外部私钥> --anchor-public-key <独立公钥hex> --out FILE [--json] [--repo PATH]\n  \
         trit-vcs audit verify-external-anchor --anchor FILE --anchor-public-key <独立公钥hex> [--json] [--repo PATH]\n  \
         trit-vcs audit bundle --out FILE --anchor <独立外锚文件> --anchor-public-key <仓外公钥hex> [--json] [--repo PATH]\n  \
         trit-vcs audit verify-bundle <FILE> --anchor-public-key <仓外公钥hex> [--offline] [--json]\n  \
         trit-vcs audit log [事件类型] [--from N] [--to N] [--json] [--repo PATH]\n  \
         trit-vcs audit show <序号> [--json] [--repo PATH]\n  \
         trit-vcs stats [--repo PATH]"
    );
    ExitCode::from(2)
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let index = args.iter().position(|arg| arg == name)?;
    args.get(index + 1).map(|s| s.as_str())
}

fn flags(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        if arg == name
            && let Some(value) = args.get(index + 1)
        {
            out.push(value.clone());
        }
    }
    out
}

fn has(args: &[String], name: &str) -> bool {
    args.iter().any(|arg| arg == name)
}

fn repo_path(args: &[String]) -> PathBuf {
    flag(args, "--repo")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 取位置参数（跳过开关及其值），用于 admit 这类"id + 文件"的命令。
fn positionals(args: &[String], flags_with_value: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut index = 1;
    while index < args.len() {
        let arg = &args[index];
        if flags_with_value.contains(&arg.as_str()) {
            index += 2;
            continue;
        }
        if arg.starts_with("--") {
            index += 1;
            continue;
        }
        out.push(arg.clone());
        index += 1;
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().cloned() else {
        return usage();
    };
    match command.as_str() {
        "init" => {
            let root = repo_path(&args);
            match Repo::init(&root) {
                Ok(repo) => {
                    println!("已初始化：{}", repo.root().join(".tritvcs").display());
                    ExitCode::SUCCESS
                }
                Err(err) => fail_err(&err, &root, "", &args),
            }
        }
        "serve" => remote_cli::serve_cmd(&args),
        "view" => remote_cli::view_cmd(&args),
        "policy" => policy_cli::policy_cmd(&args),
        "key" => key_cli::key_cmd(&args),
        "attest" => attest_cli::attest_cmd(&args),
        "add" => {
            let root = repo_path(&args);
            // 目标 = 位置参数；跳过 `--repo` 及其值
            let repo_value = flag(&args, "--repo").map(|v| v.to_string());
            let mut targets: Vec<String> = Vec::new();
            let mut index = 1;
            while index < args.len() {
                let arg = &args[index];
                if arg == "--repo" {
                    index += 2;
                    continue;
                }
                if arg.starts_with("--") || Some(arg.clone()) == repo_value {
                    index += 1;
                    continue;
                }
                targets.push(arg.clone());
                index += 1;
            }
            let mut repo = match Repo::open(&root) {
                Ok(repo) => repo,
                Err(err) => return fail_repo(&err, &root, "", &args),
            };
            if targets.is_empty() {
                eprintln!("add 需要至少一个路径");
                return ExitCode::from(2);
            }
            let files = match collect(&root, &targets) {
                Ok(files) => files,
                Err(err) => return fail_err(&err, &root, "", &args),
            };
            match repo.stage(&files, now_secs()) {
                Ok((tree, put)) => {
                    println!(
                        "已暂存 {} 个文件，树 {}（新块 {} / 复用 {}，写入 {} 字节）",
                        files.len(),
                        tree.short(),
                        put.new_chunks,
                        put.reused_chunks,
                        put.bytes_written
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => fail_err(&err, &root, "", &args),
            }
        }
        "commit" => {
            let root = repo_path(&args);
            let request = match commit_request(&args) {
                Ok(request) => request,
                Err(err) => return fail_err(&err, &root, "", &args),
            };
            let witness_digest = request
                .witness
                .as_ref()
                .map(|bytes| trit_vcs::Hash::of(bytes));
            let mut repo = match Repo::open(&root) {
                Ok(repo) => repo,
                Err(err) => return fail_repo(&err, &root, "", &args),
            };
            if has(&args, "--dry-run") {
                return verdict::preflight_run(&repo, &request, &args);
            }
            match repo.commit(request) {
                Ok(outcome) => {
                    let owner = flag(&args, "--owner").unwrap_or("");
                    let signature = if let Some(path) = flag(&args, "--sign-key") {
                        match repo.sign_commit(
                            &outcome.id,
                            std::path::Path::new(path),
                            owner,
                            now_secs() * 1000,
                        ) {
                            Ok(signature) => Some(signature),
                            Err(err) => {
                                eprintln!("提交 {} 已写入，但签名失败：{err}", outcome.id.short());
                                return fail_repo(&err, repo.root(), owner, &args);
                            }
                        }
                    } else {
                        None
                    };
                    println!(
                        "提交 {}（门禁 {}{}{}）",
                        outcome.id.short(),
                        match outcome.verdict {
                            Verdict::Allowed => "allowed".to_string(),
                            Verdict::Unclaimed => "unclaimed（已显式放行）".to_string(),
                            Verdict::Conflict { others } => format!("conflict {others:?}"),
                        },
                        match witness_digest {
                            Some(digest) => format!("，见证 {}", digest.short()),
                            None => String::new(),
                        },
                        match signature {
                            Some(hash) => format!("，签名 {}", hash.short()),
                            None => String::new(),
                        }
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => verdict::fail_repo(
                    &err,
                    repo.root(),
                    flag(&args, "--owner").unwrap_or(""),
                    &args,
                ),
            }
        }
        "witness" => {
            let root = repo_path(&args);
            let repo = match Repo::open(&root) {
                Ok(repo) => repo,
                Err(err) => return fail_repo(&err, &root, "", &args),
            };
            let Some(sep) = args.iter().position(|arg| arg == "--") else {
                eprintln!("witness 需要 `-- <命令>`");
                return ExitCode::from(2);
            };
            let command: Vec<String> = args[sep + 1..].to_vec();
            if command.is_empty() {
                eprintln!("witness 后面没有命令");
                return ExitCode::from(2);
            }
            let (tree, base) = match current_tree(&repo) {
                Ok(pair) => pair,
                Err(err) => return fail_err(&err, repo.root(), "", &args),
            };
            let started_ms = now_secs() * 1000;
            let start = std::time::Instant::now();
            let output = match std::process::Command::new(&command[0])
                .args(&command[1..])
                .current_dir(repo.root())
                .output()
            {
                Ok(output) => output,
                Err(err) => return fail(format!("启动 {} 失败：{err}", command[0])),
            };
            let elapsed_ms = start.elapsed().as_millis() as u64;
            let witness = Witness::from_run(
                tree,
                base,
                command.clone(),
                RunOutput::new(
                    output.status.code().unwrap_or(-1),
                    output.stdout,
                    output.stderr,
                    started_ms,
                    elapsed_ms,
                ),
            );
            let bytes = witness.encode();
            let path = flag(&args, "--out").map(PathBuf::from).unwrap_or_else(|| {
                repo.root()
                    .join(".tritvcs")
                    .join("witness")
                    .join(format!("{}.json", tree.to_hex()))
            });
            if let Some(parent) = path.parent()
                && let Err(err) = std::fs::create_dir_all(parent)
            {
                return fail(format!("{}: {err}", parent.display()));
            }
            if let Err(err) = std::fs::write(&path, &bytes) {
                return fail(format!("{}: {err}", path.display()));
            }
            println!(
                "见证 {}：{} → 退出 {}，{} ms",
                tree.short(),
                command.join(" "),
                witness.predicate.exit,
                witness.predicate.elapsed_ms
            );
            println!("已写入 {}", path.display());
            if witness.predicate.exit == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "admit" => {
            let root = repo_path(&args);
            let mut repo = match Repo::open(&root) {
                Ok(repo) => repo,
                Err(err) => return fail_repo(&err, &root, "", &args),
            };
            let ids = positionals(&args, &["--repo", "--witness"]);
            let Some(target) = ids.first() else {
                eprintln!("admit 需要提交 id");
                return ExitCode::from(2);
            };
            let Some(id) = trit_vcs::Hash::from_hex(target) else {
                return fail(format!("不是合法提交 id：{target}"));
            };
            let Some(path) = flag(&args, "--witness") else {
                eprintln!("admit 需要 --witness FILE");
                return ExitCode::from(2);
            };
            let bytes = match std::fs::read(path) {
                Ok(bytes) => bytes,
                Err(err) => return fail(format!("{path}: {err}")),
            };
            let commit = match repo.commit_at(&id) {
                Ok(commit) => commit,
                Err(err) => return fail_err(&err, &root, "", &args),
            };
            if let Err(err) = accept_cli::verify(
                &mut repo,
                commit.intent.as_ref(),
                &commit.tree,
                commit.parents.first(),
                &commit.session,
                &args,
            ) {
                return fail_err(&err, &root, &commit.session, &args);
            }
            match if has(&args, "--signed") {
                repo.admit_signed(&id, &bytes)
                    .map(|admission| admission.witness)
            } else {
                repo.admit(&id, &bytes)
            } {
                Ok(witness) => {
                    println!(
                        "准入通过：提交 {}，树 {}，命令 {}，退出 {}",
                        id.short(),
                        witness
                            .subject_tree()
                            .map(|t| t.short())
                            .unwrap_or_default(),
                        witness.predicate.command.join(" "),
                        witness.predicate.exit
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => fail_err(&err, &root, "", &args),
            }
        }
        "export" => transport::export_cmd(&args),
        "import" => transport::import_cmd(&args),
        "preflight" => {
            let root = repo_path(&args);
            let request = match commit_request(&args) {
                Ok(request) => request,
                Err(err) => return fail_err(&err, &root, "", &args),
            };
            let mut repo = match Repo::open(&root) {
                Ok(repo) => repo,
                Err(err) => return fail_repo(&err, &root, "", &args),
            };
            let (tree, base) = match current_tree(&repo) {
                Ok(pair) => pair,
                Err(err) => return fail_err(&err, &root, "", &args),
            };
            if let Err(err) = accept_cli::verify(
                &mut repo,
                request.intent.as_ref(),
                &tree,
                base.as_ref(),
                &request.session,
                &args,
            ) {
                return fail_err(&err, &root, &request.session, &args);
            }
            verdict::preflight_run(&repo, &request, &args)
        }
        "publish" => central_sync::publish_cmd(&args),
        "pull" => central_sync::pull_cmd(&args),
        "git-export" => bridge::export_cmd(&args),
        "git-import" => bridge::import_cmd(&args),
        "mcp" => mcp_serve::serve_cmd(&args),
        "branch" => {
            let root = repo_path(&args);
            let mut repo = match Repo::open(&root) {
                Ok(repo) => repo,
                Err(err) => return fail_repo(&err, &root, "", &args),
            };
            let parts = positionals(&args, &["--repo"]);
            if parts.first().map(|s| s.as_str()) != Some("update") || parts.len() < 3 {
                eprintln!("用法：trit-vcs branch update <ref名> <提交id> [--json] [--repo PATH]");
                return ExitCode::from(2);
            }
            let Some(target) = trit_vcs::Hash::from_hex(&parts[2]) else {
                return fail(format!("提交 id 不合法：{}", parts[2]));
            };
            match trit_vcs::branch::update_branch(&mut repo, &parts[1], &target) {
                Ok(outcome) => {
                    if has(&args, "--json") {
                        let (status, commit) = match &outcome {
                            trit_vcs::branch::BranchUpdate::Created { to } => ("created", *to),
                            trit_vcs::branch::BranchUpdate::UpToDate { at } => ("up_to_date", *at),
                            trit_vcs::branch::BranchUpdate::Advanced { to, .. } => {
                                ("advanced", *to)
                            }
                        };
                        verdict::print_json(
                            serde_json::json!({
                                "status": status,
                                "name": parts[1],
                                "commit": commit.to_hex(),
                            }),
                            &args,
                        )
                    } else {
                        println!("{}", outcome.describe(&parts[1]));
                        ExitCode::SUCCESS
                    }
                }
                Err(err) => fail_err(&err, &root, "", &args),
            }
        }
        "merge" => {
            let root = repo_path(&args);
            let mut repo = match Repo::open(&root) {
                Ok(repo) => repo,
                Err(err) => return fail_repo(&err, &root, "", &args),
            };
            let ids = positionals(&args, &["--repo", "--base"]);
            if ids.len() < 2 {
                eprintln!("merge 需要两个提交 id");
                return ExitCode::from(2);
            }
            let (Some(ours), Some(theirs)) = (
                trit_vcs::Hash::from_hex(&ids[0]),
                trit_vcs::Hash::from_hex(&ids[1]),
            ) else {
                return fail("提交 id 不合法");
            };
            let base = match flag(&args, "--base") {
                Some(value) => match trit_vcs::Hash::from_hex(value) {
                    Some(id) => Some(id),
                    None => return fail(format!("不是合法提交 id：{value}")),
                },
                None => None,
            };
            match merge::merge_audited(&mut repo, &ours, &theirs, base.as_ref()) {
                Ok(outcome) => {
                    if has(&args, "--json") {
                        let conflicts: Vec<serde_json::Value> = outcome
                            .conflicts
                            .iter()
                            .map(|conflict| {
                                let mut value = serde_json::to_value(conflict).unwrap_or_default();
                                value["object_bytes"] = serde_json::json!(conflict.object_bytes());
                                value["id"] = serde_json::json!(conflict.id().to_hex());
                                value
                            })
                            .collect();
                        let printed = verdict::print_json(
                            serde_json::json!({
                                "tree": outcome.tree.map(|tree| tree.to_hex()),
                                "merged_files": outcome.merged_files,
                                "removed_files": outcome.removed_files,
                                "conflicts": conflicts,
                            }),
                            &args,
                        );
                        // 打印本身的失败（比如 --budget 0）要立刻判红；否则继续走
                        // "有冲突 ⇒ 非零" 这条老逻辑，不能被 JSON 出口吃掉。
                        if printed != ExitCode::SUCCESS {
                            return printed;
                        }
                    } else if outcome.conflicts.is_empty() {
                        println!(
                            "合并干净：树 {}（{} 个文件合并、{} 个删除）",
                            outcome.tree.map(|tree| tree.short()).unwrap_or_default(),
                            outcome.merged_files,
                            outcome.removed_files
                        );
                    } else {
                        println!(
                            "冲突 {} 处（结构化对象，无冲突标记）：",
                            outcome.conflicts.len()
                        );
                        for conflict in &outcome.conflicts {
                            println!(
                                "  {}  {:?}  hunks={}  对象 {} B / 原文 {} B  id {}",
                                conflict.path,
                                conflict.kind,
                                conflict.hunks.len(),
                                conflict.object_bytes(),
                                conflict.raw_bytes,
                                conflict.id().short()
                            );
                        }
                    }
                    if outcome.conflicts.is_empty() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(err) => fail_err(&err, &root, "", &args),
            }
        }
        "where" => query::where_cmd(&args),
        "tests" => query::tests_cmd(&args),
        "explain" => query::explain_cmd(&args),
        "log" => {
            let root = repo_path(&args);
            let repo = match Repo::open(&root) {
                Ok(repo) => repo,
                Err(err) => return fail_repo(&err, &root, "", &args),
            };
            let filter = CommitFilter {
                tag: flag(&args, "--tag").map(str::to_string),
                evidence: flag(&args, "--evidence").map(str::to_string),
                session: flag(&args, "--session").map(str::to_string),
                grep: flag(&args, "--grep").map(str::to_string),
            };
            let mut log = match if has(&args, "--all") {
                repo.log_all()
            } else {
                repo.log()
            } {
                Ok(log) => log,
                Err(err) => return fail_err(&err, &root, "", &args),
            };
            log.retain(|(_, commit)| filter.matches(commit));
            if has(&args, "--json") {
                let rows: Vec<_> = log
                    .iter()
                    .map(|(id, commit)| {
                        serde_json::json!({
                            "id": id.to_hex(),
                            "tree": commit.tree.to_hex(),
                            "parents": commit.parents.iter().map(|p| p.to_hex()).collect::<Vec<_>>(),
                            "session": commit.session,
                            "claims": commit.claims,
                            "evidence": commit.evidence,
                            "tags": commit.tags,
                            "message": commit.message,
                            "hlc": [commit.hlc.wall_ms, commit.hlc.counter],
                            "witness": commit.witness.map(|w| w.to_hex()),
                            "claim_set": commit.claim_set.map(|c| c.to_hex()),
                            "intent": commit.intent.as_ref().map(|intent| serde_json::json!({
                                "goal": intent.goal,
                                "accept": intent.accept,
                                "base": intent.base.map(|base| base.to_hex()),
                            })),
                        })
                    })
                    .collect();
                return verdict::print_json(serde_json::json!(rows), &args);
            } else if log.is_empty() {
                println!("（还没有提交）");
            } else {
                for (id, commit) in &log {
                    println!(
                        "{}  {}  [{}]  {}{}",
                        id.short(),
                        commit.message,
                        commit.session,
                        if commit.evidence.is_empty() {
                            String::new()
                        } else {
                            format!("evidence:{} ", commit.evidence.join(","))
                        },
                        if commit.tags.is_empty() {
                            String::new()
                        } else {
                            format!("tags:{}", commit.tags.join(","))
                        }
                    );
                }
            }
            ExitCode::SUCCESS
        }
        "sparse" => sparse_cli::sparse_cmd(&args),
        "claims" => claims_cli::claims_cmd(&args),
        "status" => {
            let root = repo_path(&args);
            let repo = match Repo::open(&root) {
                Ok(repo) => repo,
                Err(err) => return fail_repo(&err, &root, "", &args),
            };
            let prefix = flag(&args, "--prefix").map(str::to_string);
            match worktree::status_scoped(&repo, prefix.as_deref()) {
                Ok((changes, stats)) => {
                    if has(&args, "--json") {
                        return verdict::print_json(
                            serde_json::json!({
                                "changes": changes,
                                "hashed": stats.hashed,
                                "cached": stats.cached,
                                "prefix": prefix,
                            }),
                            &args,
                        );
                    }
                    if changes.is_empty() {
                        println!("工作树干净（与 HEAD 逐内容一致）");
                    } else {
                        for change in &changes {
                            println!("  {:?}  {}", change.kind, change.path);
                        }
                    }
                    println!(
                        "（读了 {} 个文件，stat 缓存省了 {} 个）",
                        stats.hashed, stats.cached
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => fail_err(&err, &root, "", &args),
            }
        }
        "checkout" => checkout_cli::checkout_cmd(&args),
        "diff" => {
            let root = repo_path(&args);
            let repo = match Repo::open(&root) {
                Ok(repo) => repo,
                Err(err) => return fail_repo(&err, &root, "", &args),
            };
            let ids: Vec<&str> = args
                .iter()
                .skip(1)
                .filter(|arg| !arg.starts_with("--"))
                .map(|arg| arg.as_str())
                .collect();
            if ids.len() < 2 {
                eprintln!("diff 需要两个提交 id");
                return ExitCode::from(2);
            }
            let (Some(left), Some(right)) = (
                trit_vcs::Hash::from_hex(ids[0]),
                trit_vcs::Hash::from_hex(ids[1]),
            ) else {
                return fail("提交 id 不合法");
            };
            match worktree::diff(&repo, &left, &right) {
                Ok(changes) => {
                    if has(&args, "--json") {
                        return verdict::print_json(serde_json::json!(changes), &args);
                    } else {
                        for change in &changes {
                            println!("  {:?}  {}", change.kind, change.path);
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => fail_err(&err, &root, "", &args),
            }
        }
        "handoff" => {
            let root = repo_path(&args);
            match handoff_cli::handoff_cmd(&args) {
                Ok(code) => code,
                Err(err) => fail_err(&err, &root, "", &args),
            }
        }
        "handoff-verify" => {
            let root = repo_path(&args);
            match handoff_cli::verify_cmd(&args) {
                Ok(code) => code,
                Err(err) => fail_err(&err, &root, "", &args),
            }
        }
        "verify" => verify_cli::verify_cmd(&args),
        "audit" => audit_cli::audit_cmd(&args),
        "stats" => {
            let root = repo_path(&args);
            let repo = match Repo::open(&root) {
                Ok(repo) => repo,
                Err(err) => return fail_repo(&err, &root, "", &args),
            };
            match repo.store().stats() {
                Ok(stats) => {
                    println!(
                        "对象 {} 个，占用 {} 字节（{:.2} MiB）",
                        stats.objects,
                        stats.bytes_stored,
                        stats.bytes_stored as f64 / (1024.0 * 1024.0)
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => fail_err(&err, &root, "", &args),
            }
        }
        "-h" | "--help" | "help" => usage(),
        other => {
            eprintln!("未知命令：{other}");
            usage()
        }
    }
}

fn fail(message: impl AsRef<str>) -> ExitCode {
    eprintln!("FAIL {}", message.as_ref());
    ExitCode::FAILURE
}
