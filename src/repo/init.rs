//! `init` 的原子边界：先在 `.tritvcs.init` 里把对象库/日志准备好，再一次改名成
//! `.tritvcs`。进程死在准备阶段时，外面最多看到一个临时目录；下一次 `init` 会清掉它，
//! 不会把半初始化目录当成仓库打开。

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::journal::Journal;
use crate::repo::{Repo, RepoError};
use crate::store::Store;

const STAGE: &str = ".tritvcs.init";

struct InitStage {
    path: PathBuf,
    committed: bool,
}

impl InitStage {
    fn create(root: &Path) -> Result<Self, RepoError> {
        let path = root.join(STAGE);
        if path.exists() {
            // 上一次 init 死在准备阶段留下的临时目录；它从来不是仓库。
            fs::remove_dir_all(&path)?;
        }
        fs::create_dir_all(&path)?;
        Ok(Self {
            path,
            committed: false,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn commit(mut self, target: &Path, parent: &Path) -> Result<(), RepoError> {
        if target.exists() {
            return Err(RepoError::Io(std::io::Error::new(
                ErrorKind::AlreadyExists,
                format!("仓库目录已存在：{}", target.display()),
            )));
        }
        fs::rename(&self.path, target)?;
        self.committed = true;
        sync_parent(parent)?;
        Ok(())
    }
}

impl Drop for InitStage {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> Result<(), RepoError> {
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> Result<(), RepoError> {
    // Windows 没有可移植的目录 fsync；目录项改名本身已是原子操作。
    Ok(())
}

impl Repo {
    /// 初始化仓库。目标已存在时按旧行为重新打开，不覆盖已有状态。
    ///
    /// 新仓库先在 `.tritvcs.init` 里建好 `objects` 与 `journal.jsonl` 的父目录，
    /// 再原子改名为 `.tritvcs`；崩溃只会留下临时目录，不会留下半个仓库。
    pub fn init(root: impl Into<PathBuf>) -> Result<Self, RepoError> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        if Repo::dir(&root).is_dir() {
            return Repo::open(root);
        }
        let stage = InitStage::create(&root)?;
        let store = Store::open(stage.path())?;
        let journal = Journal::open(stage.path().join("journal.jsonl"))?;
        drop(store);
        drop(journal);
        stage.commit(&Repo::dir(&root), &root)?;
        Repo::open(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("trit-{name}-{}-{stamp}", std::process::id()))
    }

    #[test]
    fn init_ignores_a_stale_stage_and_publishes_a_complete_repo() {
        let root = temp("init-stage");
        fs::create_dir_all(root.join(STAGE)).unwrap();
        fs::write(root.join(STAGE).join("half-written"), b"not a repo").unwrap();

        let repo = Repo::init(&root).unwrap();
        assert!(root.join(".tritvcs").is_dir());
        assert!(!root.join(STAGE).exists(), "准备目录必须被改名或清掉");
        assert!(!root.join(".tritvcs").join("half-written").exists());
        assert!(repo.head().unwrap().is_none());
        drop(repo);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn init_on_an_existing_repo_keeps_its_state() {
        let root = temp("init-existing");
        let repo = Repo::init(&root).unwrap();
        drop(repo);
        let marker = root.join(".tritvcs").join("keep");
        fs::write(&marker, b"existing").unwrap();

        let repo = Repo::init(&root).unwrap();
        assert_eq!(fs::read(&marker).unwrap(), b"existing");
        drop(repo);
        let _ = fs::remove_dir_all(&root);
    }
}
