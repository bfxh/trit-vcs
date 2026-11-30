//! 跨进程排他锁：OS 级文件锁 + 进程内路径表。
//!
//! 锁文件只当占位，不靠“文件存在”表示持锁；进程被 `SIGKILL` 后内核会释放锁，
//! 残留下来的锁文件下一次仍能被正常打开。进程内再叠一张路径表，是因为 Windows
//! 的字节范围锁按进程记账，同一进程的两个句柄会互相放行；没有这张表，同进程的
//! 两个线程可以同时写同一个仓库。

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use fs2::FileExt;

pub(crate) struct LockGuard {
    file: fs::File,
    path: PathBuf,
}

#[derive(Debug)]
pub(crate) enum LockError {
    Locked,
    Io(std::io::Error),
}

fn held_locks() -> &'static Mutex<HashSet<PathBuf>> {
    static HELD: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    HELD.get_or_init(|| Mutex::new(HashSet::new()))
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        // 先释放 OS 锁，再从进程内的表里去掉：顺序反过来会让同进程的下一个写者
        // 在旧锁还没释放时进来（Windows 的文件锁按进程记账，同进程可重入）。
        let _ = fs2::FileExt::unlock(&self.file);
        let mut held = held_locks()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        held.remove(&self.path);
        // 不删锁文件：删掉会让“等着同一 inode 的进程”和“新建 inode 的进程”各持一把锁。
        // 句柄关闭时内核会释放排他锁；锁文件留在盘上只是占位，不再是“有人持锁”的判据。
    }
}

fn lock_conflict(err: &std::io::Error) -> bool {
    // Unix 的 flock 抢不到返回 WouldBlock；Windows 的 LockFileEx 返回
    // ERROR_LOCK_VIOLATION（33），在 Rust 里落成 Uncategorized，不能只认 WouldBlock。
    err.kind() == std::io::ErrorKind::WouldBlock || err.raw_os_error() == Some(33)
}

pub(crate) fn acquire(path: &Path) -> Result<LockGuard, LockError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(LockError::Io)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(LockError::Io)?;
    // 同一仓库可能用 "." / "./" / 符号链接等不同写法到达；先归一化，进程内表才认得出
    // 是同一把锁。文件刚创建时 canonicalize 已可用；失败就退回原路径。
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut held = held_locks()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if held.contains(&path) {
        return Err(LockError::Locked);
    }
    match file.try_lock_exclusive() {
        Ok(()) => {
            held.insert(path.clone());
            Ok(LockGuard { file, path })
        }
        Err(err) if lock_conflict(&err) => Err(LockError::Locked),
        Err(err) => Err(LockError::Io(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    fn lock_violation_error_is_reported_as_locked() {
        assert!(lock_conflict(&std::io::Error::from_raw_os_error(33)));
        assert!(!lock_conflict(&std::io::Error::from_raw_os_error(5)));
    }

    #[test]
    fn os_lock_blocks_another_process_and_recovers_after_kill() {
        if let Ok(child_path) = std::env::var("TRIT_FSLOCK_CHILD") {
            let guard = acquire(Path::new(&child_path)).unwrap();
            fs::write(Path::new(&child_path).with_extension("ready"), b"ready").unwrap();
            std::thread::sleep(Duration::from_secs(30));
            drop(guard);
            return;
        }

        let dir = std::env::temp_dir().join(format!("trit-fslock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lock");
        let ready = path.with_extension("ready");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "fslock::tests::os_lock_blocks_another_process_and_recovers_after_kill",
                "--nocapture",
            ])
            .env("TRIT_FSLOCK_CHILD", &path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready.exists() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("子进程没有在 10 秒内拿到锁");
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        match acquire(&path) {
            Err(LockError::Locked) => {}
            Err(err) => panic!("另一个进程持锁时应报 Locked，实际 Io({err:?})"),
            Ok(_) => panic!("另一个进程持锁时不该拿到锁"),
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(acquire(&path).is_ok(), "子进程被杀后锁必须由内核释放");
        let _ = fs::remove_dir_all(&dir);
    }
}
