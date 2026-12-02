//! 连接槽的 RAII 释放：panic 时也要归还计数。

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) struct ConnectionSlot {
    pub(super) connections: Arc<AtomicUsize>,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.connections.fetch_sub(1, Ordering::SeqCst);
    }
}
