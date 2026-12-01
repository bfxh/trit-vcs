//! 文件映射还原：先证明 `FileMap.size` 与块长度一致，再分配输出。
//!
//! 这里不按 `map.size` 预留容量：`FileMap` 是仓库内对象，恶意仓库可以把 `size` 写成
//! `u64::MAX`，按它预分配会在读完任何块之前就 capacity overflow 或 OOM。

use super::{Hash, Store, StoreError};

pub(super) fn get_file(store: &Store, id: &Hash) -> Result<Vec<u8>, StoreError> {
    let map = store.file_map(id)?;
    if map.size > isize::MAX as u64 {
        return Err(StoreError::BadMap(format!(
            "文件映射长度 {} 超过平台可表示范围",
            map.size
        )));
    }
    let mut out = Vec::new();
    let mut total = 0u64;
    for chunk in &map.chunks {
        let bytes = store.get_chunk(chunk)?;
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| StoreError::BadMap("文件映射的块长度累加溢出".to_string()))?;
        if total > map.size {
            return Err(StoreError::BadMap(format!(
                "文件映射 size={}，块长度已超过它",
                map.size
            )));
        }
        out.try_reserve(bytes.len())
            .map_err(|e| StoreError::BadMap(format!("文件内容无法分配: {e}")))?;
        out.extend_from_slice(&bytes);
    }
    if total != map.size {
        return Err(StoreError::BadMap(format!(
            "文件映射 size={}，块长度和={total}",
            map.size
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::super::FileMap;
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("trit-vcs-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn bad_map(store: &Store, size: u64) -> Hash {
        let chunk = store.put_chunk(b"x").unwrap().0;
        let malicious = serde_json::to_vec(&FileMap {
            size,
            chunks: vec![chunk],
        })
        .unwrap();
        store.put_chunk(&malicious).unwrap().0
    }

    #[test]
    fn file_map_size_over_platform_bound_is_rejected() {
        let root = temp("bad-map-huge");
        let store = Store::open(&root).unwrap();
        let map_id = bad_map(&store, u64::MAX);
        match store.get_file(&map_id) {
            Err(StoreError::BadMap(message)) => {
                assert!(
                    message.contains("超过平台"),
                    "应先在平台边界拒绝：{message}"
                );
            }
            other => panic!("超大 FileMap 必须报 BadMap，而不是分配或 panic：{other:?}"),
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn file_map_size_must_match_chunk_bytes() {
        let root = temp("bad-map-sum");
        let store = Store::open(&root).unwrap();
        let map_id = bad_map(&store, 2);
        match store.get_file(&map_id) {
            Err(StoreError::BadMap(message)) => {
                assert!(
                    message.contains("块长度和"),
                    "应报块长度和不一致：{message}"
                );
            }
            other => panic!("size 与块长度不一致必须报 BadMap：{other:?}"),
        }
        let _ = fs::remove_dir_all(&root);
    }
}
