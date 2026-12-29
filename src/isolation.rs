// Modified by apizero for ZDA. See NOTICE.
//! Operating system limits for analysis and optional MCP worker isolation.
//!
//! The library runs in the caller's process. The MCP server can run input
//! parsing in separate workers, monitor them and replace a failed worker.
//! With the `mcp` feature, `protocol` defines bounded JSON frames, `pool`
//! schedules requests and enforces deadlines, and `worker` handles requests.
//! [`os_limits`] provides the platform-specific limits.

#[cfg(all(feature = "mcp", any(zda_linux, zda_android)))]
mod cgroup;
pub mod os_limits;
#[cfg(feature = "mcp")]
pub mod pool;
#[cfg(feature = "mcp")]
pub mod protocol;
#[cfg(feature = "mcp")]
pub mod worker;

/// Default size of the pool's memory limit per worker: the workers together
/// may commit at most half of physical memory, and each gets between 1 GiB
/// (more than ten times the peak resident set of the benchmark sweeps) and
/// 4 GiB. Without a physical memory figure, 2 GiB.
#[cfg(feature = "mcp")]
pub fn default_memory_limit(workers: usize) -> u64 {
    const GIB: u64 = 1024 * 1024 * 1024;
    match os_limits::physical_memory() {
        Some(physical) => (physical / 2 / workers.max(1) as u64).clamp(GIB, 4 * GIB),
        None => 2 * GIB,
    }
}
