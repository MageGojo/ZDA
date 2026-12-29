// Modified by APIzero for ZDA. See NOTICE.
//! One allocator per process so the live-heap measurement covers the
//! parsed image and just this reader. The generated selectors are the
//! input to a query, independent of how the Mach-O was loaded.

mod common;

use std::time::Instant;
use zda::{
    macho_meta::{MachoMeta, MetaStatus},
    macho_meta_query::{ImageMetadata, Request, answer},
    objc::ObjcMetadata,
};

#[global_allocator]
static ALLOCATOR: common::CountingAllocator = common::CountingAllocator;

#[test]
fn a_late_selector_page_does_not_build_json_for_the_skipped_rows() {
    let count = 65_536;
    let offset = count - 9;
    let image = ImageMetadata {
        meta: MachoMeta::default(),
        swift: Default::default(),
        objc: ObjcMetadata {
            status: Some(MetaStatus::Complete),
            selrefs: (0..count)
                .map(|index| {
                    (
                        0x1_0000_0000 + index as u64 * 8,
                        format!("row{index}:with:"),
                    )
                })
                .collect(),
            ..Default::default()
        },
    };
    let request = Request {
        kind: "selectors".into(),
        offset,
        limit: 8,
        ..Default::default()
    };
    let (_, before) = common::allocation_peaks().unwrap();
    let started = Instant::now();
    let page = answer("test", &image, &request).unwrap();
    let elapsed = started.elapsed();
    let (largest, peak) = common::allocation_peaks().unwrap();
    assert_eq!(page["status"], "complete");
    assert_eq!(page["total"], count);
    assert_eq!(page["next_offset"], count - 1);
    let rows = page["selectors"].as_array().unwrap();
    assert_eq!(rows.len(), request.limit);
    for (i, row) in rows.iter().enumerate() {
        let n = offset + i;
        assert_eq!(row["selector"], format!("row{n}:with:"));
        assert_eq!(
            row["selector_reference"],
            format!("0x{:x}", 0x1_0000_0000 + n as u64 * 8)
        );
        assert_eq!(row["arguments"], 2);
    }
    let delta = peak.saturating_sub(before);
    eprintln!(
        "{}",
        serde_json::json!({
            "rows":count,"offset":offset,"returned":rows.len(),
            "peak_before":before,"peak_after":peak,"peak_growth_bytes":delta,
            "largest_request_bytes":largest, "elapsed_us":elapsed.as_micros(),
            "reply_bytes": serde_json::to_vec(&page).unwrap().len(),
        })
    );
    // Two MiB allows allocator and JSON implementation differences. The
    // input map itself is retained in both high-water marks.
    assert!(
        delta <= 2 * 1024 * 1024,
        "page grew the live high-water mark by {delta} bytes"
    );
}
