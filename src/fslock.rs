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
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Err(LockError::Locked),
        Err(err) => Err(LockError::Io(err)),
    }
}
