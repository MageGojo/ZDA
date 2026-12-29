// Modified by apizero for ZDA. See NOTICE.
//! High-level Rust entry points over the existing analysis and storage APIs.
//!
//! Keep one [`Engine`] per store. Clones share verified indexes and input
//! caches. Each operation has its own session, and a later operation that
//! needs bytes reopens a verified snapshot instead of the original path.

use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    artifact::{self, ArtifactInfo, ArtifactKind},
    store::{self, Snapshot},
};

#[cfg(feature = "native")]
use crate::onecall::IndexCache;

#[cfg(feature = "jvm")]
use crate::jvm_store::JvmInputCache;

#[cfg(feature = "dex")]
use crate::dex_pseudocode_store::DexInputCache;

#[cfg(zda_analyzer)]
mod code;
#[cfg(any(feature = "archive", feature = "native"))]
mod containers;
#[cfg(zda_analyzer)]
mod evidence;
#[cfg(feature = "native")]
mod mapping;
#[cfg(feature = "native")]
mod native;
#[cfg(zda_analyzer)]
mod plan;

#[cfg(zda_analyzer)]
pub use crate::sweep_results::{IntegrityEntry, IntegrityPage, ResultIntegrity};
#[cfg(zda_analyzer)]
pub use code::{CodeId, CodePage, Function};
#[cfg(zda_analyzer)]
pub use evidence::EvidencePage;
#[cfg(feature = "native")]
pub use mapping::{
    ArmLayout, ArmMode, BankRegion, M68kAbi, M68kCpu, M68kOptions, RawLayout, RetroCpu, RetroLayout,
};
#[cfg(feature = "native")]
pub use native::{NativeAnnotations, NativePage, Symbols};
#[cfg(zda_analyzer)]
pub use plan::{
    Analyzer, Counts, MissingFeature, Progress, RowStatus, Sweep, SweepId, SweepPage, SweepRow,
};

/// A zero-based window. Always continue with the returned `next_offset`.
/// Each operation applies the same size constraints as its underlying reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub offset: usize,
    pub limit: usize,
}

impl Page {
    pub const fn new(offset: usize, limit: usize) -> Self {
        Self { offset, limit }
    }

    fn check(self) -> Result<()> {
        ensure!(self.limit > 0, "page limit must be positive");
        ensure!(
            self.offset.checked_add(self.limit).is_some(),
            "page range overflow"
        );
        Ok(())
    }
}

impl Default for Page {
    fn default() -> Self {
        Self::new(0, 32)
    }
}

struct Shared {
    root: PathBuf,
    #[cfg(feature = "native")]
    native: IndexCache,
    #[cfg(feature = "dex")]
    dex: DexInputCache,
    #[cfg(feature = "jvm")]
    jvm: JvmInputCache,
}

/// Store and reusable input caches. Cloning does not copy the binaries.
/// No global runtime, process, working-directory change or UI is required.
#[derive(Clone)]
pub struct Engine {
    shared: Arc<Shared>,
    max_input_bytes: u64,
}

/// A verified file identity in an [`Engine`]. The file name is never used as
/// a selector. Persist [`Binary::id`] and use [`Engine::open_id`] after restart.
#[derive(Clone)]
pub struct Binary {
    engine: Engine,
    id: String,
    size: u64,
    kind: ArtifactKind,
}

impl Engine {
    /// Create or open a store, using the standard input size limit.
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        Self::with_limit(root, store::default_max_input_bytes())
    }

    /// Limit newly imported and reopened inputs. Individual decoders can
    /// impose smaller limits. The store directory is resolved once.
    pub fn with_limit(root: impl AsRef<Path>, max_input_bytes: u64) -> Result<Self> {
        ensure!(max_input_bytes > 0, "input limit must be positive");
        let root = root.as_ref();
        ensure!(!root.as_os_str().is_empty(), "store path is empty");
        store::trust::admit_store_location(root)?;
        store::trust::prepare_store_root(root)?;
        Ok(Self {
            shared: Arc::new(Shared {
                root: root.canonicalize()?,
                #[cfg(feature = "native")]
                native: IndexCache::default(),
                #[cfg(feature = "dex")]
                dex: DexInputCache::default(),
                #[cfg(feature = "jvm")]
                jvm: JvmInputCache::default(),
            }),
            max_input_bytes,
        })
    }

    /// Absolute root for interoperating with the lower-level store APIs.
    pub fn store(&self) -> &Path {
        &self.shared.root
    }

    /// Open a host-selected local path. For paths supplied by another party
    /// use [`Engine::open_under`] with a host-selected import root.
    pub fn open(&self, path: impl AsRef<Path>) -> Result<Binary> {
        self.imported(store::snapshot_input_reusing_verified(
            path.as_ref(),
            self.store(),
            self.max_input_bytes,
        )?)
    }

    /// Use the existing confined import walk and exclude the analysis store.
    pub fn open_under(
        &self,
        root: &store::ImportRootAnchor,
        requested: impl AsRef<Path>,
    ) -> Result<Binary> {
        let (path, file) = root.resolve_file_outside_store(requested.as_ref(), self.store())?;
        self.imported(store::snapshot_input_from_file_reusing_verified(
            &path,
            file,
            self.store(),
            self.max_input_bytes,
        )?)
    }

    /// Persist bytes without requiring the host to create a temporary file.
    pub fn open_bytes(&self, bytes: &[u8]) -> Result<Binary> {
        ensure!(
            bytes.len() as u64 <= self.max_input_bytes,
            "input exceeds configured byte limit"
        );
        self.open_reader(bytes)
    }

    /// Import from the reader's current position. A read error or an
    /// excessive length leaves no published partial input.
    pub fn open_reader(&self, reader: impl Read) -> Result<Binary> {
        self.imported(store::snapshot_reader(
            reader,
            self.store(),
            self.max_input_bytes,
        )?)
    }

    /// Reopen by SHA-256. A missing ID never falls back to a path lookup.
    pub fn open_id(&self, binary_id: &str) -> Result<Binary> {
        let id = binary_id.to_ascii_lowercase();
        let path = self.snapshot(&id)?;
        Ok(Binary {
            engine: self.clone(),
            id,
            size: path.metadata()?.len(),
            kind: artifact::kind(&path)?,
        })
    }

    fn snapshot(&self, binary_id: &str) -> Result<PathBuf> {
        store::open_snapshot_with_max_bytes(self.store(), binary_id, Some(self.max_input_bytes))
    }

    fn imported(&self, snapshot: Snapshot) -> Result<Binary> {
        ensure!(
            snapshot.size <= self.max_input_bytes,
            "input exceeds configured byte limit"
        );
        Ok(Binary {
            engine: self.clone(),
            id: snapshot.binary_id,
            size: snapshot.size,
            kind: artifact::kind(&snapshot.path)?,
        })
    }
}

impl Binary {
    #[cfg(any(
        feature = "archive",
        feature = "dex",
        feature = "jvm",
        feature = "cil",
        feature = "wasm"
    ))]
    fn require_kind(&self, expected: ArtifactKind) -> Result<()> {
        ensure!(
            self.kind == expected,
            "expected {expected:?} input, got {:?}",
            self.kind
        );
        Ok(())
    }

    /// SHA-256 used by the CLI, MCP server and all saved artifacts.
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Format observed from the input bytes, including `Unknown`.
    pub fn kind(&self) -> ArtifactKind {
        self.kind
    }

    fn snapshot(&self) -> Result<PathBuf> {
        self.engine.snapshot(self.id())
    }

    /// Inspect the first directory page without decompiling any function.
    pub fn inspect(&self) -> Result<ArtifactInfo> {
        self.inspect_page(Page::default())
    }

    pub fn inspect_page(&self, page: Page) -> Result<ArtifactInfo> {
        page.check()?;
        artifact::inspect_page(&self.snapshot()?, page.offset, page.limit)
    }
}
