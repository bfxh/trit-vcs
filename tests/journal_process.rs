//! G5 并发写夹具：10 个真实子进程同时追加同一本 journal。
//!
//! 每个子进程先打开 journal，再抢 `journal.lock` 追加；父进程确认全部成功，
//! 然后重新打开并验链，要求恰好 10 条、seq 0..9 连续。线程测试只覆盖同进程，
//! 这里用独立进程覆盖 OS 级排他锁与“拿锁后按文件长度重读”的组合。

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;
use trit_vcs::journal::Journal;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("trit-journal-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("journal.jsonl")
}

#[test]
fn ten_processes_append_one_chain() {
    if let Ok(path) = std::env::var("TRIT_JOURNAL_CHILD") {
        let index: u64 = std::env::var("TRIT_JOURNAL_INDEX")
            .unwrap()
            .parse()
            .unwrap();
        let mut journal = Journal::open(&path).unwrap();
        journal
            .append("concurrent", json!({"writer": index}), 1_000 + index)
            .unwrap();
        return;
    }

    let path = temp("ten-process");
    let exe = std::env::current_exe().unwrap();
    let mut children = Vec::new();
    for index in 0..10 {
        children.push(
            Command::new(&exe)
                .args(["--exact", "ten_processes_append_one_chain"])
                .env("TRIT_JOURNAL_CHILD", &path)
                .env("TRIT_JOURNAL_INDEX", index.to_string())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
    }

    let deadline = Instant::now() + Duration::from_secs(60);
    for child in &mut children {
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                if !status.success() {
                    let mut diagnostic = String::new();
                    if let Some(mut stderr) = child.stderr.take() {
                        let _ = stderr.read_to_string(&mut diagnostic);
                    }
                    panic!("子进程追加失败：{status}；stderr：{diagnostic}");
                }
                break;
            }
            if Instant::now() > deadline {
                for child in &mut children {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                panic!("10 个子进程没有在 60 秒内完成追加");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    let journal = Journal::open(&path).unwrap();
    let events = journal.events();
    assert_eq!(events.len(), 10, "10 个进程必须各写一条，不能丢或重");
    for (expected, event) in events.iter().enumerate() {
        assert_eq!(event.seq, expected as u64, "seq 必须连续，不能重号");
    }
    let mut writers: Vec<u64> = events
        .iter()
        .map(|event| event.payload["writer"].as_u64().unwrap())
        .collect();
    writers.sort_unstable();
    assert_eq!(writers, (0..10).collect::<Vec<_>>());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
