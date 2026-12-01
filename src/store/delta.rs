//! 增量块的 base 只按 pack 偏移记录，索引里没有反向哈希；这里从索引重建
//! `delta chunk -> base chunk` 的边，供只读闭包/审计把仍被增量依赖的旧块算入保留集。

use std::collections::HashMap;

use crate::hash::Hash;

use super::Store;

impl Store {
    pub(crate) fn delta_base_edges(&self) -> HashMap<Hash, Hash> {
        let index = self.index.borrow();
        let by_span: HashMap<(u64, u64), Hash> = index
            .iter()
            .map(|(hash, entry)| ((entry.offset, entry.len), *hash))
            .collect();
        let mut edges = HashMap::new();
        for (hash, entry) in index.iter() {
            if entry.is_delta()
                && let Some(base) = by_span.get(&(entry.base_off, entry.base_len))
            {
                edges.insert(*hash, *base);
            }
        }
        edges
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn temp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("trit-vcs-store-{name}-{}", std::process::id()))
    }

    fn realistic(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(if i % 61 == 0 {
                b'\n'
            } else {
                b'a' + (state % 26) as u8
            });
        }
        out
    }

    /// 增量块的 base 只按 pack 偏移记录，索引里没有反向哈希；重建出的边必须指回
    /// 上一版文件映射里的块，供只读闭包把旧块算入保留集。
    #[test]
    fn delta_edges_point_from_new_chunk_to_base_chunk() {
        let root = temp("delta-edges");
        let _ = std::fs::remove_dir_all(&root);
        let store = Store::open(&root).unwrap();
        let base = realistic(60_000, 31);
        let (first, _) = store.put_file(&base).unwrap();
        let mut edited = base.clone();
        edited.splice(30_000..30_000, b"-- inserted line --\n".to_vec());
        let (second, _) = store.put_file_with_prev(&edited, Some(first)).unwrap();
        let base_map = store.file_map(&first).unwrap();
        let new_map = store.file_map(&second).unwrap();
        let edges = store.delta_base_edges();
        assert!(!edges.is_empty(), "局部修改应产生增量边");
        assert!(
            new_map.chunks.iter().any(|chunk| {
                edges
                    .get(chunk)
                    .is_some_and(|base| base_map.chunks.contains(base))
            }),
            "至少一个增量块必须指回上一版块"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
