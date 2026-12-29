// Modified by apizero for ZDA. See NOTICE.
//! Bounded, resumable pseudocode sweeps of the managed PE MethodDef table.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cil_pseudocode_store::{
    CilPseudocodeArtifact, Profile, build_pseudocode_batch_with_snapshot,
    sweep_inventory_with_snapshot,
};
use crate::store::{is_redirect, object_directory, validate_binary_id};
use crate::sweep::{SweepResultStatus, SweepStatus, publish_json, read_json_for_store};
use crate::sweep_results::{
    self, BatchRecord, Isolated, checked_directory, claim_batch, is_transient, isolate_batch,
    open_checked_lock, transient_member,
};

pub const MAX_SWEEP_SLICE_METHODS: usize = sweep_results::MAX_BATCH_ROWS;
pub const MAX_SWEEP_PAGE_ENTRIES: usize = 128;
const MAX_SWEEP_METHODS: usize = 1_000_000;
const MAX_PLAN_BYTES: u64 = 4096;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    binary_id: String,
    profile: String,
    method_count: usize,
}

impl Plan {
    fn id(&self) -> Result<String> {
        Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(self)?)))
    }

    fn validate(&self) -> Result<Profile> {
        ensure!(
            self.method_count <= MAX_SWEEP_METHODS,
            "CIL sweep requires a bounded inventory of at most {MAX_SWEEP_METHODS} MethodDefs"
        );
        Profile::from_name(&self.profile)
    }
}

#[derive(Debug, Serialize)]
pub struct Progress {
    pub binary_id: String,
    pub sweep_id: String,
    pub status: SweepStatus,
    pub method_count: usize,
    pub pending: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processed_this_call: Option<usize>,
    pub complete: usize,
    pub partial: usize,
    pub unsupported: usize,
    pub failed: usize,
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub binary_id: String,
    pub sweep_id: String,
    pub offset: usize,
    pub entries: Vec<Entry>,
    pub next_offset: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub token: u32,
    pub result: Option<MethodResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MethodStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
    Absent,
}

impl MethodStatus {
    fn from_artifact(status: &str) -> Result<Self> {
        match status {
            "complete" => Ok(Self::Complete),
            "partial" => Ok(Self::Partial),
            "unsupported" => Ok(Self::Unsupported),
            "failed" => Ok(Self::Failed),
            "absent" => Ok(Self::Absent),
            _ => bail!("invalid CIL pseudocode artifact status"),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MethodResult {
    pub status: MethodStatus,
    pub artifact_id: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredResult {
    sweep_id: String,
    token: u32,
    result: MethodResult,
}

impl BatchRecord for StoredResult {
    fn status(&self) -> SweepResultStatus {
        match self.result.status {
            MethodStatus::Complete => SweepResultStatus::Complete,
            MethodStatus::Partial => SweepResultStatus::Partial,
            // Absent bodies retain their own status in the row. Batch filenames
            // and progress counts classify them as unsupported.
            MethodStatus::Unsupported | MethodStatus::Absent => SweepResultStatus::Unsupported,
            MethodStatus::Failed => SweepResultStatus::Failed,
        }
    }
}

/// Prepare a plan for a caller-verified snapshot of a managed PE.
pub fn prepare_with_snapshot(root: &Path, binary_id: &str, path: &Path) -> Result<Progress> {
    validate_binary_id(binary_id)?;
    let plan = Plan {
        binary_id: binary_id.to_owned(),
        profile: Profile::CURRENT.name().to_owned(),
        method_count: sweep_inventory_with_snapshot(root, binary_id, path)?,
    };
    plan.validate()?;
    let sweep_id = plan.id()?;
    let directory = sweep_directory(root, binary_id, &sweep_id, true)?;
    checked_directory(&directory, "claims", true)?;
    checked_directory(&directory, "results", true)?;
    let manifest = directory.join("plan.json");
    if !manifest.try_exists()? {
        let prepare = open_checked_lock(&directory.join("prepare.lock"))?;
        prepare.lock()?;
        if !manifest.try_exists()? {
            publish_json(&manifest, &plan, MAX_PLAN_BYTES)?;
        }
    }
    Runner::open(root, binary_id, &sweep_id)?.progress()
}

/// Keep a validated immutable plan while independent workers share disk results.
pub struct Runner {
    root: PathBuf,
    plan: Plan,
    profile: Profile,
    sweep_id: String,
    directory: PathBuf,
}

impl Runner {
    pub fn open(root: &Path, binary_id: &str, sweep_id: &str) -> Result<Self> {
        let directory = sweep_directory(root, binary_id, sweep_id, false)?;
        let manifest = directory.join("plan.json");
        let metadata = fs::symlink_metadata(&manifest)?;
        ensure!(
            !is_redirect(&metadata) && metadata.is_file(),
            "invalid CIL sweep plan file"
        );
        let plan: Plan = read_json_for_store(root, &manifest, MAX_PLAN_BYTES)?;
        let profile = plan.validate()?;
        ensure!(
            plan.id()? == sweep_id && plan.binary_id == binary_id,
            "CIL sweep plan digest or binary ID mismatch"
        );
        Ok(Self {
            root: root.to_owned(),
            plan,
            profile,
            sweep_id: sweep_id.to_owned(),
            directory,
        })
    }

    pub fn progress(&self) -> Result<Progress> {
        let results = checked_directory(&self.directory, "results", false)?;
        Ok(self.summarize(&self.statuses(&results)?, None))
    }

    /// Resolve the verified snapshot only after acquiring claims for pending rows.
    ///
    /// A MethodDef whose build panics is recorded as failed with a
    /// `panic: ` diagnostic and the rest of the slice is published. A
    /// transient store or I/O error records no row until
    /// `MAX_TRANSIENT_ATTEMPTS` attempts, counted in the claim file, have
    /// ended that way; the row then fails with a `retries_exhausted: `
    /// diagnostic. `processed_this_call` counts published rows.
    pub fn run_with_snapshot(
        &self,
        max_methods: usize,
        open: impl FnOnce() -> Result<PathBuf>,
    ) -> Result<Progress> {
        ensure!(
            (1..=MAX_SWEEP_SLICE_METHODS).contains(&max_methods),
            "CIL sweep slice budget must be 1..={MAX_SWEEP_SLICE_METHODS}"
        );
        let results = checked_directory(&self.directory, "results", true)?;
        let claims_dir = checked_directory(&self.directory, "claims", true)?;
        let claims = claim_batch(&claims_dir, 0, max_methods, || self.statuses(&results))?;
        let processed = if claims.is_empty() {
            0
        } else {
            self.run_claims(&results, &claims, &open()?, &Default::default())?
        };
        drop(claims);
        Ok(self.summarize(&self.statuses(&results)?, Some(processed)))
    }

    /// Drain available claims using one verified input for this invocation.
    /// Rows held by another process or awaiting a retry can remain pending.
    pub fn run_to_completion(
        &self,
        workers: usize,
        open: impl Fn() -> Result<PathBuf> + Sync,
    ) -> Result<Progress> {
        let results = checked_directory(&self.directory, "results", true)?;
        let claims_dir = checked_directory(&self.directory, "claims", true)?;
        let path = sweep_results::SharedInput::default();
        let snapshot = sweep_results::SharedInput::default();
        let (statuses, processed) = sweep_results::run_all_batches(
            &claims_dir,
            0,
            workers,
            || self.statuses(&results),
            |claims| {
                let path = path.get(&open)?;
                self.run_claims(&results, claims, &path, &snapshot)
            },
        )?;
        Ok(self.summarize(&statuses, Some(processed)))
    }

    fn run_claims(
        &self,
        results: &Path,
        claims: &[(usize, fs::File)],
        path: &Path,
        cache: &sweep_results::SharedInput<crate::cil_pseudocode_store::VerifiedSnapshot>,
    ) -> Result<usize> {
        let tokens: Vec<_> = claims
            .iter()
            .map(|(index, _)| method_token(*index))
            .collect();
        // A panic in one MethodDef becomes that row's failure only.
        let artifacts = isolate_batch(&tokens, |tokens| {
            build_pseudocode_batch_with_snapshot(
                &self.root,
                &self.plan.binary_id,
                tokens,
                path,
                self.profile,
                cache,
            )
        })?;
        let failed = |diagnostic| MethodResult {
            status: MethodStatus::Failed,
            artifact_id: None,
            error: Some(diagnostic),
        };
        let mut rows = Vec::with_capacity(claims.len());
        for (((index, claim), token), artifact) in claims.iter().zip(tokens).zip(artifacts) {
            let result = match artifact {
                Isolated::Panicked(diagnostic) => failed(diagnostic),
                // A store or I/O error may not repeat. Leave the row
                // pending until its bounded attempts are used.
                Isolated::Built(Err(error)) if is_transient(&error) => {
                    match transient_member(claim, &error) {
                        Some(diagnostic) => failed(diagnostic),
                        None => continue,
                    }
                }
                Isolated::Built(artifact) => self.method_result(token, artifact)?,
            };
            rows.push((
                *index,
                StoredResult {
                    sweep_id: self.sweep_id.clone(),
                    token,
                    result,
                },
            ));
        }
        let processed = rows.len();
        if processed != 0 {
            sweep_results::publish_batch(results, &rows)?;
        }
        Ok(processed)
    }

    fn method_result(
        &self,
        token: u32,
        artifact: Result<CilPseudocodeArtifact>,
    ) -> Result<MethodResult> {
        let artifact = match artifact {
            Ok(artifact) => artifact,
            Err(error) => {
                return Ok(MethodResult {
                    status: MethodStatus::Failed,
                    artifact_id: None,
                    error: Some(bounded_message(&format!("{error:#}"))),
                });
            }
        };
        ensure!(
            artifact.metadata.binary_id == self.plan.binary_id
                && artifact.metadata.token == token
                && artifact.metadata.schema_version == self.profile.schema_version(),
            "unexpected CIL pseudocode artifact for MethodDef {token:#010x}"
        );
        validate_binary_id(&artifact.artifact_id)?;
        Ok(MethodResult {
            status: MethodStatus::from_artifact(&artifact.metadata.status)?,
            artifact_id: Some(artifact.artifact_id),
            error: artifact
                .metadata
                .diagnostics
                .first()
                .map(|d| bounded_message(d)),
        })
    }

    fn statuses(&self, results: &Path) -> Result<Vec<Option<SweepResultStatus>>> {
        sweep_results::scan_batch_statuses_for_store(&self.root, results, self.plan.method_count, 0)
    }

    fn summarize(
        &self,
        statuses: &[Option<SweepResultStatus>],
        processed_this_call: Option<usize>,
    ) -> Progress {
        let method_count = self.plan.method_count;
        let mut progress = Progress {
            binary_id: self.plan.binary_id.clone(),
            sweep_id: self.sweep_id.clone(),
            status: SweepStatus::Pending,
            method_count,
            pending: 0,
            processed_this_call,
            complete: 0,
            partial: 0,
            unsupported: 0,
            failed: 0,
        };
        for status in statuses {
            match status {
                None => progress.pending += 1,
                Some(SweepResultStatus::Complete) => progress.complete += 1,
                Some(SweepResultStatus::Partial) => progress.partial += 1,
                Some(SweepResultStatus::Unsupported) => progress.unsupported += 1,
                Some(SweepResultStatus::Failed) => progress.failed += 1,
            }
        }
        progress.status = match progress.pending {
            0 if progress.complete == method_count => SweepStatus::Complete,
            0 if progress.unsupported == method_count => SweepStatus::Unsupported,
            0 if progress.failed == method_count => SweepStatus::Failed,
            0 => SweepStatus::Partial,
            pending if pending == method_count => SweepStatus::Pending,
            _ => SweepStatus::InProgress,
        };
        progress
    }

    /// Visit ordered rows from a single verified index, including one page
    /// for an empty plan. Only one page of results is materialized at a time.
    pub fn visit_pages(
        &self,
        limit: usize,
        mut visit: impl FnMut(Page) -> Result<()>,
    ) -> Result<()> {
        ensure!(
            (1..=MAX_SWEEP_PAGE_ENTRIES).contains(&limit),
            "CIL sweep page limit must be 1..={MAX_SWEEP_PAGE_ENTRIES}"
        );
        let count = self.plan.method_count;
        let results = checked_directory(&self.directory, "results", false)?;
        let index = sweep_results::scan_batches_for_store(&self.root, &results, count, 0)?;
        let mut offset = 0;
        loop {
            let end = (offset + limit).min(count);
            visit(self.read_indexed_page(&results, &index, offset, end)?)?;
            if end == count {
                return Ok(());
            }
            offset = end;
        }
    }

    fn read_indexed_page(
        &self,
        results: &Path,
        index: &sweep_results::ResultIndex,
        offset: usize,
        end: usize,
    ) -> Result<Page> {
        let mut entries: Vec<_> = (offset..end)
            .map(|index| Entry {
                token: method_token(index),
                result: None,
            })
            .collect();
        index.visit_records(results, offset..end, |index, row: StoredResult| {
            let entry = &mut entries[index - offset];
            validate_result_row(&self.sweep_id, entry.token, &row)?;
            entry.result = Some(row.result);
            Ok(())
        })?;
        Ok(Page {
            binary_id: self.plan.binary_id.clone(),
            sweep_id: self.sweep_id.clone(),
            offset,
            entries,
            next_offset: (end < self.plan.method_count).then_some(end),
        })
    }
}

pub(crate) fn read_integrity(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    offset: usize,
    limit: usize,
) -> Result<sweep_results::IntegrityPage> {
    let runner = Runner::open(root, binary_id, sweep_id)?;

    let first_body = 0;
    let results = checked_directory(&runner.directory, "results", false)?;
    let index = sweep_results::scan_batches_for_store(
        root,
        &results,
        runner.plan.method_count,
        first_body,
    )?;
    index.integrity_page(
        &results,
        binary_id,
        sweep_id,
        first_body,
        offset,
        limit,
        |row, saved: &StoredResult| validate_result_row(sweep_id, method_token(row), saved),
    )
}

fn validate_result_row(sweep_id: &str, token: u32, row: &StoredResult) -> Result<()> {
    ensure!(
        row.sweep_id == sweep_id && row.token == token,
        "CIL sweep result MethodDef or plan mismatch"
    );
    if let Some(artifact_id) = &row.result.artifact_id {
        validate_binary_id(artifact_id)?;
    } else {
        ensure!(
            row.result.status == MethodStatus::Failed && row.result.error.is_some(),
            "CIL sweep MethodDef result lacks an artifact ID or failure diagnostic"
        );
    }
    Ok(())
}

pub fn read_page(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    offset: usize,
    limit: usize,
) -> Result<Page> {
    ensure!(
        (1..=MAX_SWEEP_PAGE_ENTRIES).contains(&limit),
        "CIL sweep page limit must be 1..={MAX_SWEEP_PAGE_ENTRIES}"
    );
    let runner = Runner::open(root, binary_id, sweep_id)?;
    let method_count = runner.plan.method_count;
    ensure!(
        offset <= method_count,
        "CIL sweep offset exceeds MethodDef count"
    );
    let end = (offset + limit).min(method_count);
    let results = checked_directory(&runner.directory, "results", false)?;
    let index = sweep_results::scan_batches_for_store(root, &results, method_count, 0)?;
    runner.read_indexed_page(&results, &index, offset, end)
}

fn method_token(index: usize) -> u32 {
    0x0600_0001 + index as u32
}

fn sweep_directory(root: &Path, binary_id: &str, sweep_id: &str, create: bool) -> Result<PathBuf> {
    validate_binary_id(binary_id)?;
    validate_binary_id(sweep_id).context("invalid CIL sweep ID")?;
    let object = object_directory(root, binary_id, false)?;
    let sweeps = checked_directory(&object, "cil-sweeps", create)?;
    checked_directory(&sweeps, sweep_id, create)
}

fn bounded_message(message: &str) -> String {
    message.chars().take(512).collect()
}

#[cfg(test)]
#[path = "../tests/common/cil_fixture.rs"]
mod cil_fixture;

#[cfg(test)]
mod tests {
    use super::cil_fixture::synthetic_managed_pe;
    use super::*;
    use crate::{
        cil_pseudocode_store,
        store::{Materialization, default_max_input_bytes, snapshot_input},
    };

    struct TestRoot {
        path: PathBuf,
        cleanup: bool,
    }

    impl TestRoot {
        fn new() -> Self {
            #[cfg(windows)]
            {
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let path = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"))
                    .join(format!("zda-cil-sweep-{}-{sequence}", std::process::id()));
                Self {
                    path,
                    cleanup: true,
                }
            }
            #[cfg(not(windows))]
            {
                Self {
                    path: std::env::temp_dir(),
                    cleanup: false,
                }
            }
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            if self.cleanup {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }

    fn test_materialization() -> Result<(TestRoot, Materialization)> {
        let root = TestRoot::new();
        let materialization = Materialization::new(&root.path)?;
        Ok((root, materialization))
    }

    #[cfg(windows)]
    #[test]
    fn local_plan_with_public_file_acl_is_refused() -> Result<()> {
        let (_test_root, scratch) = test_materialization()?;
        let root = scratch.directory();
        let binary_id = "a".repeat(64);
        object_directory(root, &binary_id, true)?;
        ensure!(
            crate::store::trust::origin(root) == crate::store::trust::Origin::Local,
            "test store was not local"
        );
        let plan = Plan {
            binary_id: binary_id.clone(),
            profile: Profile::CURRENT.name().to_owned(),
            method_count: 0,
        };
        let sweep_id = plan.id()?;
        let directory = sweep_directory(root, &binary_id, &sweep_id, true)?;
        let manifest = directory.join("plan.json");
        publish_json(&manifest, &plan, MAX_PLAN_BYTES)?;
        Runner::open(root, &binary_id, &sweep_id)?;
        let changed = std::process::Command::new("icacls")
            .arg(&manifest)
            .arg("/grant")
            .arg("*S-1-1-0:(M)")
            .output()?;
        ensure!(changed.status.success(), "icacls could not change plan ACL");
        let refused = Runner::open(root, &binary_id, &sweep_id)
            .err()
            .context("a public Local CIL plan was admitted")?;
        ensure!(
            refused
                .downcast_ref::<crate::store::trust::UnsafeLocalCache>()
                .is_some(),
            "unexpected Local plan refusal: {refused:#}"
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn public_nonempty_result_directory_refuses_cil_publication() -> Result<()> {
        let (_test_root, scratch) = test_materialization()?;
        let root = scratch.directory();
        let binary_id = "e".repeat(64);
        object_directory(root, &binary_id, true)?;
        let plan = Plan {
            binary_id: binary_id.clone(),
            profile: Profile::CURRENT.name().to_owned(),
            method_count: 0,
        };
        let sweep_id = plan.id()?;
        let directory = sweep_directory(root, &binary_id, &sweep_id, true)?;
        checked_directory(&directory, "claims", true)?;
        let results = checked_directory(&directory, "results", true)?;
        publish_json(&directory.join("plan.json"), &plan, MAX_PLAN_BYTES)?;
        let runner = Runner::open(root, &binary_id, &sweep_id)?;
        fs::write(results.join("existing"), b"occupied")?;
        let changed = std::process::Command::new("icacls")
            .arg(&results)
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)(R)")
            .output()?;
        ensure!(
            changed.status.success(),
            "icacls could not change result ACL"
        );
        let refused = runner
            .run_with_snapshot(1, || panic!("no CIL methods need a source"))
            .err()
            .context("a public result directory admitted a CIL sweep write")?;
        ensure!(
            format!("{refused:#}").contains("confidential directory")
                || format!("{refused:#}").contains("access list"),
            "unexpected result-directory refusal: {refused:#}"
        );
        Ok(())
    }

    #[test]
    fn full_sweep_resumes_slices_around_busy_rows_then_pages_offline() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_test_root, scratch) = test_materialization()?;
        let root = scratch.directory();
        let source = root.join("many.dll");
        let count = 2 * MAX_SWEEP_PAGE_ENTRIES + 7;
        fs::write(&source, synthetic_managed_pe(count))?;
        let snapshot = snapshot_input(&source, root, default_max_input_bytes())?;
        let id = &snapshot.binary_id;
        let plan = prepare_with_snapshot(root, id, &snapshot.path)?;
        let runner = Runner::open(root, id, &plan.sweep_id)?;
        let opens = AtomicUsize::new(0);
        let open = || {
            opens.fetch_add(1, Ordering::Relaxed);
            Ok(snapshot.path.clone())
        };
        for workers in [0, 5] {
            assert!(runner.run_to_completion(workers, open).is_err());
        }
        assert_eq!(opens.load(Ordering::Relaxed), 0);
        assert!(
            runner
                .run_to_completion(2, || bail!("missing input"))
                .is_err()
        );
        assert_eq!(runner.run_with_snapshot(2, open)?.complete, 2);
        let locked = open_checked_lock(&runner.directory.join("claims/9.lock"))?;
        locked.lock()?;
        let progress = runner.run_to_completion(4, open)?;
        assert_eq!(progress.processed_this_call, Some(count - 3));
        assert_eq!((progress.pending, progress.complete), (1, count - 1));
        assert_eq!(opens.load(Ordering::Relaxed), 2);
        let busy = runner.run_to_completion(2, || bail!("all remaining claims held"))?;
        assert_eq!((busy.pending, busy.processed_this_call), (1, Some(0)));
        let gap = read_page(root, id, &plan.sweep_id, 9, 1)?;
        assert!(gap.entries[0].result.is_none());
        drop(locked);
        let resumed = Runner::open(root, id, &plan.sweep_id)?;
        let done = resumed.run_to_completion(1, open)?;
        assert_eq!((done.complete, done.processed_this_call), (count, Some(1)));
        fs::remove_file(&snapshot.path)?;
        let replay = resumed.run_to_completion(4, || bail!("offline replay"))?;
        assert_eq!(replay.processed_this_call, Some(0));
        let mut next = 0;
        resumed.visit_pages(61, |page| {
            assert_eq!(page.offset, next);
            let regular = read_page(root, id, &plan.sweep_id, next, 61)?;
            assert_eq!(serde_json::to_vec(&regular)?, serde_json::to_vec(&page)?);
            for entry in page.entries {
                assert_eq!(entry.token, method_token(next));
                let result = entry.result.context("expected result")?;
                assert_eq!(result.status, MethodStatus::Complete);
                assert!(result.artifact_id.is_some());
                next += 1;
            }
            assert_eq!(page.next_offset, (next < count).then_some(next));
            Ok(())
        })?;
        assert_eq!(next, count);
        for limit in [0, MAX_SWEEP_PAGE_ENTRIES + 1] {
            assert!(resumed.visit_pages(limit, |_| Ok(())).is_err());
        }
        assert!(resumed.visit_pages(1, |_| bail!("sink closed")).is_err());
        Ok(())
    }

    #[test]
    fn empty_assembly_has_one_terminal_page_and_does_not_load_input() -> Result<()> {
        let (_test_root, scratch) = test_materialization()?;
        let root = scratch.directory();
        let source = root.join("empty.dll");
        fs::write(&source, synthetic_managed_pe(0))?;
        let snapshot = snapshot_input(&source, root, default_max_input_bytes())?;
        let id = &snapshot.binary_id;
        let plan = prepare_with_snapshot(root, id, &snapshot.path)?;
        let runner = Runner::open(root, id, &plan.sweep_id)?;
        let progress = runner.run_to_completion(2, || bail!("no bodies"))?;
        assert_eq!(
            (progress.method_count, progress.processed_this_call),
            (0, Some(0))
        );
        let mut pages = 0;
        runner.visit_pages(128, |page| {
            pages += 1;
            assert!(page.entries.is_empty() && page.next_offset.is_none());
            Ok(())
        })?;
        assert_eq!(pages, 1);
        Ok(())
    }

    #[test]
    fn v3_to_v7_plans_sweep_one_managed_assembly_side_by_side() -> Result<()> {
        let (_test_root, scratch) = test_materialization()?;
        let root = scratch.directory();
        let source = root.join("synthetic-3.dll");
        fs::write(&source, synthetic_managed_pe(3))?;
        let snapshot = snapshot_input(&source, root, default_max_input_bytes())?;
        let binary_id = &snapshot.binary_id;

        // A new plan is v7.
        let prepared = prepare_with_snapshot(root, binary_id, &snapshot.path)?;
        assert_eq!(prepared.method_count, 3);
        let current = Runner::open(root, binary_id, &prepared.sweep_id)?
            .run_with_snapshot(3, || Ok(snapshot.path.clone()))?;
        assert_eq!(
            (current.complete, current.pending, current.failed),
            (3, 0, 0)
        );

        let mut plans = vec![(prepared.sweep_id, 7)];
        for schema in [3, 4, 5, 6] {
            let plan = format!(
                r#"{{"binary_id":"{binary_id}","profile":"cil_pseudocode-v{schema}","method_count":3}}"#
            );
            let id = format!("{:x}", Sha256::digest(plan.as_bytes()));
            let directory = sweep_directory(root, binary_id, &id, true)?;
            checked_directory(&directory, "claims", true)?;
            checked_directory(&directory, "results", true)?;
            fs::write(directory.join("plan.json"), plan)?;
            let old = Runner::open(root, binary_id, &id)?
                .run_with_snapshot(3, || Ok(snapshot.path.clone()))?;
            assert_eq!((old.complete, old.pending, old.failed), (3, 0, 0));
            plans.push((id, schema));
        }

        // All read back after the input is gone, each under its own schema.
        fs::remove_file(&snapshot.path)?;
        for (sweep_id, schema) in plans {
            let page = read_page(root, binary_id, &sweep_id, 0, 3)?;
            assert_eq!(page.entries.len(), 3);
            for entry in page.entries {
                let result = entry.result.context("a swept method has a result")?;
                let artifact_id = result.artifact_id.context("a complete method is stored")?;
                let doc =
                    cil_pseudocode_store::page(root, binary_id, entry.token, &artifact_id, 0, 8)?;
                assert_eq!(doc.artifact.metadata.schema_version, schema);
                assert_eq!(doc.artifact.metadata.status, "complete");
                let texts: Vec<_> = doc.lines.iter().map(|line| line.text.as_str()).collect();
                // No tokens and no exception regions: these profiles print
                // the same rows.
                assert_eq!(
                    texts,
                    ["IL_0000: s0 = cil.ldc.i4.1(1)", "IL_0001: return s0"],
                    "schema {schema}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn legacy_plan_resumes_with_legacy_artifacts() -> Result<()> {
        let (_test_root, scratch) = test_materialization()?;
        let root = scratch.directory();
        let source = root.join("source");
        fs::write(&source, b"not a PE")?;
        let snapshot = snapshot_input(&source, root, default_max_input_bytes())?;
        let binary_id = &snapshot.binary_id;
        let plan = format!(
            r#"{{"binary_id":"{binary_id}","profile":"cil_pseudocode-v1","method_count":2}}"#
        );
        let sweep_id = format!("{:x}", Sha256::digest(plan.as_bytes()));
        let directory = sweep_directory(root, binary_id, &sweep_id, true)?;
        checked_directory(&directory, "claims", true)?;
        checked_directory(&directory, "results", true)?;
        fs::write(directory.join("plan.json"), plan)?;

        let runner = Runner::open(root, binary_id, &sweep_id)?;
        assert_eq!(
            runner
                .run_with_snapshot(1, || Ok(snapshot.path.clone()))?
                .pending,
            1
        );
        let current = cil_pseudocode_store::build_with_snapshot(
            root,
            binary_id,
            method_token(1),
            &snapshot.path,
        )?;
        assert_eq!(current.metadata.schema_version, 7);
        let runner = Runner::open(root, binary_id, &sweep_id)?;
        let progress = runner.run_with_snapshot(1, || Ok(snapshot.path.clone()))?;
        assert_eq!((progress.unsupported, progress.pending), (2, 0));
        fs::remove_file(&snapshot.path)?;

        let page = read_page(root, binary_id, &sweep_id, 0, 2)?;
        for entry in page.entries {
            let result = entry.result.unwrap();
            assert_eq!(result.status, MethodStatus::Unsupported);
            let artifact_id = result.artifact_id.unwrap();
            assert_ne!(artifact_id, current.artifact_id);
            let artifact =
                cil_pseudocode_store::page(root, binary_id, entry.token, &artifact_id, 0, 1)?;
            assert_eq!(artifact.artifact.metadata.schema_version, 1);
        }
        let artifact = cil_pseudocode_store::page(
            root,
            binary_id,
            method_token(1),
            &current.artifact_id,
            0,
            1,
        )?;
        assert_eq!(artifact.artifact.metadata.schema_version, 7);
        Ok(())
    }

    #[test]
    fn retries_uncommitted_claims_and_checks_paged_token_identity() {
        let (_test_root, scratch) = test_materialization().unwrap();
        let root = scratch.directory();
        let binary_id = "0".repeat(64);
        object_directory(root, &binary_id, true).unwrap();
        let plan = Plan {
            binary_id: binary_id.clone(),
            profile: Profile::V1.name().to_owned(),
            method_count: 2,
        };
        let sweep_id = plan.id().unwrap();
        let directory = sweep_directory(root, &binary_id, &sweep_id, true).unwrap();
        let claims = checked_directory(&directory, "claims", true).unwrap();
        let results = checked_directory(&directory, "results", true).unwrap();
        publish_json(&directory.join("plan.json"), &plan, MAX_PLAN_BYTES).unwrap();
        let runner = Runner::open(root, &binary_id, &sweep_id).unwrap();
        assert!(
            runner
                .run_with_snapshot(2, || bail!("snapshot temporarily unavailable"))
                .is_err()
        );
        let locked = claim_batch(&claims, 0, 2, || runner.statuses(&results)).unwrap();
        assert_eq!(locked.len(), 2);
        let skipped = runner
            .run_with_snapshot(2, || panic!("all pending rows are locked"))
            .unwrap();
        assert_eq!(skipped.processed_this_call, Some(0));
        drop(locked);

        let failed = |token| StoredResult {
            sweep_id: sweep_id.clone(),
            token,
            result: MethodResult {
                status: MethodStatus::Failed,
                artifact_id: None,
                error: Some("fixture diagnostic".to_owned()),
            },
        };
        sweep_results::publish_batch(
            &results,
            &[(0, failed(0x0600_0001)), (1, failed(0x0600_0001))],
        )
        .unwrap();
        let progress = runner
            .run_with_snapshot(2, || panic!("all rows are committed"))
            .unwrap();
        assert_eq!((progress.failed, progress.pending), (2, 0));
        assert_eq!(progress.status, SweepStatus::Failed);
        let page = read_page(root, &binary_id, &sweep_id, 0, 1).unwrap();
        assert_eq!(page.entries[0].token, 0x0600_0001);
        assert_eq!(page.next_offset, Some(1));
        let error = read_page(root, &binary_id, &sweep_id, 1, 1).unwrap_err();
        assert!(error.to_string().contains("MethodDef or plan mismatch"));
    }
}
