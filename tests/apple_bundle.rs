// Modified by apizero for ZDA. See NOTICE.
//! Entry selection, Universal coordinates, path inference and sweep replay.
mod common;

use anyhow::Result;
use common::{Scratch, corpus::*};
use std::{fs, path::PathBuf};
use zda::{
    macho_slice_view,
    store::{self, apple_bundle::*},
};

const APP: &str = "Payload/Case.app/Info.plist";
const MAIN: &str = "Payload/Case.app/Runner";
const LIB: &str = "Payload/Case.app/Frameworks/libA.dylib";
const INSTALL: &str = "@rpath/libA.dylib";
const RUN: u32 = 0x8000_001c;
const LOAD: u32 = 0xc;

fn info(name: &str) -> Vec<u8> {
    format!("<plist><dict><key>CFBundleExecutable</key><string>{name}</string></dict></plist>")
        .into_bytes()
}

fn image(cpu: u32, library: bool, paths: &[(u32, &str)]) -> Vec<u8> {
    let mut source = if cpu == CPU_ARM64 {
        macho(cpu, 0, &AARCH64_CODE, None)
    } else {
        macho(cpu, 3, &X86_64_CODE, None)
    };
    let b = &mut source.bytes;
    if library {
        le32(b, 12, 6);
    }
    let count = u32::from_le_bytes(b[16..20].try_into().unwrap());
    let mut at = source.commands_end;
    for &(cmd, path) in paths {
        let offset = if cmd == RUN { 12 } else { 24 };
        let len = (offset + path.len() + 1).next_multiple_of(8);
        assert!(at + len <= MACHO_CODE_OFFSET);
        le32(b, at, cmd);
        le32(b, at + 4, len as u32);
        le32(b, at + 8, offset as u32);
        b[at + offset..at + offset + path.len()].copy_from_slice(path.as_bytes());
        at += len;
    }
    le32(b, 16, count + paths.len() as u32);
    le32(b, 20, (at - 32) as u32);
    source.bytes
}

fn main_image() -> Vec<u8> {
    image(
        CPU_ARM64,
        false,
        &[(RUN, "@executable_path/Frameworks"), (LOAD, INSTALL)],
    )
}

fn save(scratch: &Scratch, b: &[u8]) -> Result<(PathBuf, String)> {
    let root = scratch.path().join("store");
    let input = scratch.file("container.bin", b);
    let id = store::snapshot_input(&input, &root, 16 << 20)?.binary_id;
    fs::remove_file(input)?;
    Ok((root, id))
}

#[test]
fn app_extension_framework_and_loose_library_keep_origins_across_pages() -> Result<()> {
    let scratch = Scratch::new("apple-pages");
    let app = image(
        CPU_ARM64,
        false,
        &[
            (RUN, "@executable_path/Frameworks"),
            (LOAD, "@rpath/A.framework/Core"),
            (0x8000_0018, "/usr/lib/libSystem.B.dylib"),
        ],
    );
    let lib = image(CPU_ARM64, true, &[(0xd, INSTALL)]);
    let fw = image(
        CPU_ARM64,
        true,
        &[
            (0xd, "@rpath/A.framework/Core"),
            (LOAD, "@loader_path/../libA.dylib"),
        ],
    );
    let ext = image(
        CPU_ARM64,
        false,
        &[(RUN, "@executable_path/../../Frameworks"), (LOAD, INSTALL)],
    );
    let data = zip_archive(
        &[
            (MAIN, &app),
            (APP, &info("Runner")),
            (LIB, &lib),
            (
                "Payload/Case.app/Frameworks/A.framework/Info.plist",
                &info("Core"),
            ),
            ("Payload/Case.app/Frameworks/A.framework/Core", &fw),
            (
                "Payload/Case.app/PlugIns/Sample.appex/Info.plist",
                &info("Extension"),
            ),
            ("Payload/Case.app/PlugIns/Sample.appex/Extension", &ext),
            ("Payload/Case.app/Other.txt", b"not code"),
        ],
        true,
    );
    let (root, id) = save(&scratch, &data)?;
    let q = Request {
        limit: 1,
        link_limit: 1,
        ..Default::default()
    };
    let first = q.analyze(&root, &id)?;
    assert_eq!(first.inventory.archive_entries, 8);
    assert_eq!(first.inventory.images, 4);
    assert_eq!(first.inventory.declarations, 3);
    assert_eq!(first.inventory.applications, 1);
    assert_eq!(first.inventory.extensions, 1);
    assert_eq!(first.next_offset, Some(1));
    let row = &first.images[0];
    assert_eq!(row.member.role, Role::Application);
    assert_eq!(row.member.declaration.as_ref().unwrap().info_index, 1);
    assert_eq!(row.member.zip_index, Some(0));
    assert_eq!(row.member.name, MAIN);
    assert_eq!(row.next_link_offset, Some(1));
    assert_eq!(row.dependencies[0].target_index, Some(2), "{row:?}");
    let second = Request {
        link_offset: 1,
        ..q
    }
    .analyze(&root, &id)?;
    assert_eq!(
        second.images[0].dependencies[0].resolution,
        Resolution::ExternalSystem
    );
    assert_eq!(second.images[0].dependencies[0].ordinal, 2);
    assert_eq!(second.images[0].next_link_offset, None);
    let full = Request::default().analyze(&root, &id)?;
    for (i, role) in [
        Role::Application,
        Role::Dylib,
        Role::Framework,
        Role::Extension,
    ]
    .into_iter()
    .enumerate()
    {
        let row = &full.images[i];
        assert_eq!(row.member.role, role);
        let pin = store::read_child_origin(&root, row.member.origin_id.as_deref().unwrap())?;
        assert_eq!(pin["parent_binary_id"], id);
        assert_eq!(pin["index"], row.member.zip_index.unwrap());
        assert_eq!(
            pin["zip_member"]["source"]["stored_offset"],
            row.member.stored_offset.unwrap()
        );
        assert_eq!(pin["binary_id"], *row.binary_id.as_ref().unwrap());
        let next = Request { offset: i, ..q }.analyze(&root, &id)?;
        assert_eq!(next.images[0].binary_id, row.binary_id);
        assert_eq!(next.images[0].member.origin_id, row.member.origin_id);
    }
    for row in &full.images[2..] {
        let edge = &row.dependencies[0];
        assert_eq!(edge.resolution, Resolution::PackageCandidate);
        assert_eq!(edge.target_binary_id, full.images[1].binary_id);
        assert_eq!(edge.target_path.as_deref(), Some(LIB));
    }
    Ok(())
}

#[test]
fn universal_keeps_every_slice_even_when_one_header_is_bad() -> Result<()> {
    let scratch = Scratch::new("apple-slices");
    let arm = main_image();
    let x86 = image(CPU_X86_64, false, &[]);
    let mut unsupported = arm.clone();
    le32(&mut unsupported, 4, 0x0200_000c);
    let mut bad = arm.clone();
    le32(&mut bad, 20, 0xffff_fffc);
    let data = fat_macho(&[
        (CPU_ARM64, 0, &arm),
        (CPU_ARM64, 0, &bad),
        (0x0200_000c, 0, &unsupported),
        (CPU_X86_64, 3, &x86),
    ]);
    let (root, id) = save(&scratch, &data)?;
    let response = Request::default().analyze(&root, &id)?;
    assert_eq!(response.status, Status::Partial);
    assert_eq!(response.inventory.container, "universal_macho");
    assert_eq!(response.inventory.unavailable, 2);
    assert_eq!(response.images.len(), 4);
    assert_eq!(response.images[1].status, Status::Failed);
    assert_eq!(response.images[2].status, Status::Unsupported);
    assert_eq!(response.images[2].architecture, Some("arm64_32"));
    let path = store::open_snapshot(&root, &id)?;
    for index in [0, 3] {
        let row = &response.images[index];
        let (standalone, sel) = macho_slice_view::select(&root, &path, &id, index)?;
        assert_eq!(
            row.binary_id.as_deref(),
            Some(standalone.binary_id.as_str())
        );
        let slice = row.slice.as_ref().unwrap();
        assert_eq!(slice.index, index);
        assert_eq!(
            (slice.offset, slice.size),
            (sel.slice.offset, sel.slice.size)
        );
        assert_eq!(row.member.member_binary_id.as_deref(), Some(id.as_str()));
    }
    assert!(
        Request {
            offset: 5,
            ..Default::default()
        }
        .analyze(&root, &id)
        .is_err()
    );
    Ok(())
}

#[test]
fn protected_code_keeps_clear_siblings_and_absolute_slice_offsets() -> Result<()> {
    let scratch = Scratch::new("apple-protected");
    let protected = macho(CPU_ARM64, 0, &AARCH64_CODE, Some(1)).bytes;
    let clear = macho(CPU_X86_64, 3, &X86_64_CODE, Some(0)).bytes;
    let fat = fat_macho(&[(CPU_ARM64, 0, &protected), (CPU_X86_64, 3, &clear)]);
    let (root, id) = save(
        &scratch,
        &zip_archive(&[(APP, &info("Runner")), (MAIN, &fat)], true),
    )?;
    let response = Request::default().analyze(&root, &id)?;
    let rows = &response.images;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].status, Status::Partial);
    assert_eq!(
        rows[0].encryption.as_ref().unwrap().file_offset,
        0x1000 + MACHO_CODE_OFFSET as u64
    );
    assert!(rows[1].encryption.is_none());
    assert_eq!(rows[1].status, Status::Complete, "{:?}", rows[1]);
    assert_eq!(rows[0].member.origin_id, rows[1].member.origin_id);
    assert_ne!(rows[0].binary_id, rows[1].binary_id);
    Ok(())
}

#[test]
fn mismatched_or_ambiguous_libraries_never_bind_by_basename() -> Result<()> {
    let scratch = Scratch::new("apple-resolve");
    let main = main_image();
    let arm = image(CPU_ARM64, true, &[(0xd, INSTALL)]);
    let x86 = image(CPU_X86_64, true, &[(0xd, INSTALL)]);
    let both = fat_macho(&[(CPU_X86_64, 3, &x86), (CPU_ARM64, 0, &arm)]);
    let dup = fat_macho(&[(CPU_ARM64, 0, &arm), (CPU_ARM64, 0, &arm)]);
    for (library, result) in [
        (&x86, Resolution::Incompatible),
        (&both, Resolution::PackageCandidate),
        (&dup, Resolution::Ambiguous),
    ] {
        let data = zip_archive(
            &[
                (APP, &info("Runner")),
                (MAIN, &main),
                (LIB, library),
                ("Payload/Case.app/Other/libA.dylib", &arm),
            ],
            false,
        );
        let (root, id) = save(&scratch, &data)?;
        let page = Request::default().analyze(&root, &id)?;
        let edge = &page.images[0].dependencies[0];
        assert_eq!(edge.resolution, result, "{edge:?}");
        if result == Resolution::PackageCandidate {
            assert_eq!(edge.target_index, Some(2));
            assert_eq!(edge.target_binary_id, page.images[2].binary_id);
        } else {
            assert_eq!(edge.target_binary_id, None);
            assert_eq!(page.images[0].status, Status::Partial);
        }
    }
    Ok(())
}

#[test]
fn class_resource_does_not_become_a_broken_universal_binary() -> Result<()> {
    let scratch = Scratch::new("apple-java-class");
    let java = jvm_class(b"()V", &[0xb1], &[]);
    let root_app = image(CPU_ARM64, false, &[]);
    let fat = fat_macho(&[(CPU_ARM64, 0, &root_app)]);
    let (root, id) = save(
        &scratch,
        &zip_archive(
            &[
                (APP, &info("Runner")),
                (MAIN, &fat),
                ("Payload/Case.app/Resources/Service.class", &java),
                ("Payload/Case.app/Resources/magic", &java),
            ],
            true,
        ),
    )?;
    let page = Request::default().analyze(&root, &id)?;
    assert_eq!(page.inventory.universal_members, 1);
    assert_eq!(page.inventory.images, 1, "{:?}", page.inventory);
    assert_eq!(page.inventory.java_class_resources, 2);
    assert_eq!(page.status, Status::Complete);
    let (root, id) = save(&scratch, &java)?;
    assert!(Request::default().analyze(&root, &id).is_err());
    Ok(())
}

#[test]
fn macos_framework_version_and_helper_are_resolved_without_following_links() -> Result<()> {
    let scratch = Scratch::new("apple-macos-version");
    let app = image(
        CPU_X86_64,
        false,
        &[
            (RUN, "@executable_path/../Frameworks"),
            (LOAD, "@rpath/Test.framework/Versions/A/Code"),
            (LOAD, "@rpath/Test.framework/Code"),
        ],
    );
    let service = image(CPU_X86_64, false, &[(LOAD, "/usr/lib/libSystem.B.dylib")]);
    let library = image(
        CPU_X86_64,
        true,
        &[(0xd, "@rpath/Test.framework/Versions/A/Code")],
    );
    let mut data = zip_archive(
        &[
            ("Mac.app/Contents/Info.plist", &info("Program")),
            ("Mac.app/Contents/MacOS/Program", &app),
            (
                "Mac.app/Contents/Frameworks/Test.framework/Versions/A/Resources/Info.plist",
                &info("Code"),
            ),
            (
                "Mac.app/Contents/Frameworks/Test.framework/Versions/A/Code",
                &library,
            ),
            (
                "Mac.app/Contents/XPCServices/Helper.xpc/Contents/Info.plist",
                &info("Helper"),
            ),
            (
                "Mac.app/Contents/XPCServices/Helper.xpc/Contents/MacOS/Helper",
                &service,
            ),
            (
                "Mac.app/Contents/Frameworks/Test.framework/Code",
                b"Versions/A/Code",
            ),
        ],
        false,
    );
    let tail = data.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    data[tail + 5] = 3; // Unix host, symbolic link in the external attributes.
    le32(&mut data, tail + 38, 0o120777 << 16);
    let (root, id) = save(&scratch, &data)?;
    let page = Request::default().analyze(&root, &id)?;
    assert_eq!(page.inventory.skipped_links, 1);
    assert_eq!(page.images.len(), 3);
    assert_eq!(page.images[1].member.role, Role::Framework);
    assert_eq!(page.images[2].member.role, Role::XpcService);
    assert_eq!(page.images[0].dependencies[0].target_index, Some(1));
    assert_eq!(
        page.images[0].dependencies[1].resolution,
        Resolution::Unresolved
    );
    assert_eq!(
        page.images[2].dependencies[0].resolution,
        Resolution::ExternalSystem
    );
    assert_eq!(page.status, Status::Partial);
    Ok(())
}

#[test]
fn ordinary_dylib_with_an_executable_declaration_is_not_an_executable_context() -> Result<()> {
    let scratch = Scratch::new("apple-not-executable");
    let wrong = image(
        CPU_ARM64,
        true,
        &[(RUN, "@executable_path/Frameworks"), (LOAD, INSTALL)],
    );
    let lib = image(CPU_ARM64, true, &[]);
    let (root, id) = save(
        &scratch,
        &zip_archive(
            &[(APP, &info("Runner")), (MAIN, &wrong), (LIB, &lib)],
            false,
        ),
    )?;
    let report = Request::default().analyze(&root, &id)?;
    assert_eq!(report.images[0].status, Status::Partial);
    assert_eq!(report.images[0].dependencies[0].target_index, None);
    Ok(())
}

#[test]
fn dynamic_lookup_is_not_lost_on_empty_library_pages() -> Result<()> {
    let scratch = Scratch::new("apple-dynamic-lookup");
    for paths in [&[][..], &[(LOAD, "/usr/lib/libSystem.B.dylib")][..]] {
        let mut lib = image(CPU_ARM64, true, paths);
        // Second nlist_64 is now undefined with DYNAMIC_LOOKUP_ORDINAL.
        lib[0x814..0x820].fill(0);
        lib[0x814] = 1;
        lib[0x817] = 0xfe;
        let (root, id) = save(&scratch, &lib)?;
        for link_offset in [0, 1, usize::MAX] {
            let page = Request {
                link_offset,
                ..Default::default()
            }
            .analyze(&root, &id)?;
            let row = &page.images[0];
            assert_eq!(row.unscoped_imports, 1, "{row:?}");
            assert_eq!(row.status, Status::Partial);
            assert_eq!(page.status, Status::Partial);
            assert_eq!(
                row.dependencies.len(),
                paths.len().saturating_sub(link_offset)
            );
        }
    }
    Ok(())
}

#[test]
fn unrelated_applications_cannot_satisfy_traversing_loader_paths() -> Result<()> {
    let scratch = Scratch::new("apple-unrelated-apps");
    let app = image(
        CPU_ARM64,
        false,
        &[
            (LOAD, "@loader_path/../Other.app/libA.dylib"),
            (LOAD, "@loader_path/../Case.app/Frameworks/libA.dylib"),
            (RUN, "@executable_path/../Other.app"),
            (LOAD, INSTALL),
        ],
    );
    let lib = image(CPU_ARM64, true, &[]);
    let (root, id) = save(
        &scratch,
        &zip_archive(
            &[
                (APP, &info("Runner")),
                (MAIN, &app),
                (LIB, &lib),
                ("Payload/Other.app/libA.dylib", &lib),
            ],
            false,
        ),
    )?;
    let page = Request::default().analyze(&root, &id)?;
    assert_eq!(page.images[0].dependencies.len(), 3);
    for edge in &page.images[0].dependencies {
        assert_ne!(edge.resolution, Resolution::PackageCandidate, "{edge:?}");
        assert_eq!(edge.target_binary_id, None);
    }
    Ok(())
}

#[test]
fn invalid_ordinal_path_does_not_shift_following_load_commands() -> Result<()> {
    let scratch = Scratch::new("apple-ordinals");
    let app = image(
        CPU_ARM64,
        false,
        &[(LOAD, ""), (LOAD, "@loader_path/Frameworks/libA.dylib")],
    );
    let library = image(CPU_ARM64, true, &[]);
    let (root, id) = save(
        &scratch,
        &zip_archive(
            &[(APP, &info("Runner")), (MAIN, &app), (LIB, &library)],
            false,
        ),
    )?;
    let page = Request::default().analyze(&root, &id)?;
    let row = &page.images[0];
    assert_eq!(row.status, Status::Partial);
    assert_eq!(row.dependencies[0].install_name, None);
    assert_eq!(row.dependencies[0].resolution, Resolution::Invalid);
    assert_eq!(row.dependencies[1].ordinal, 2);
    assert_eq!(row.dependencies[1].resolution, Resolution::PackageCandidate);
    assert_eq!(row.dependencies[1].target_index, Some(1));
    assert_eq!(
        row.dependencies[1].install_name.as_deref(),
        Some("@loader_path/Frameworks/libA.dylib")
    );
    Ok(())
}

#[test]
fn duplicate_physical_paths_keep_distinct_origins_but_no_unique_binding() -> Result<()> {
    let scratch = Scratch::new("apple-duplicate");
    let other = "Payload/Case.app/Frameworks/libB.dylib";
    let lib = image(CPU_ARM64, true, &[(0xd, INSTALL)]);
    let mut data = zip_archive(
        &[
            (APP, &info("Runner")),
            (MAIN, &main_image()),
            (LIB, &lib),
            (other, &lib),
        ],
        false,
    );
    let positions = data
        .windows(other.len())
        .enumerate()
        .filter_map(|(i, b)| (b == other.as_bytes()).then_some(i))
        .collect::<Vec<_>>();
    assert_eq!(positions.len(), 2);
    for pos in positions {
        data[pos..pos + LIB.len()].copy_from_slice(LIB.as_bytes());
    }
    let (root, id) = save(&scratch, &data)?;
    let page = Request::default().analyze(&root, &id)?;
    assert_eq!(page.inventory.duplicate_names, 1);
    assert_eq!(page.inventory.images, 3);
    assert_eq!(page.inventory.unique_images, 2);
    assert_eq!(
        page.images[0].dependencies[0].resolution,
        Resolution::Ambiguous
    );
    assert!(page.images[1].member.duplicate_name && page.images[2].member.duplicate_name);
    assert_eq!(page.images[1].binary_id, page.images[2].binary_id);
    assert_ne!(
        page.images[1].member.origin_id,
        page.images[2].member.origin_id
    );
    assert_eq!(page.status, Status::Partial);
    Ok(())
}

#[test]
fn repeat_pages_keep_origin_files_and_repair_only_damaged_records() -> Result<()> {
    let scratch = Scratch::new("apple-origin-replay");
    let app = image(CPU_ARM64, false, &[]);
    let (root, parent) = save(
        &scratch,
        &zip_archive(&[(APP, &info("Runner")), (MAIN, &app)], true),
    )?;
    let analyze = || Request::default().analyze(&root, &parent);
    let first = analyze()?;
    assert_eq!(first.status, Status::Complete);
    let image = &first.images[0];
    let child = image.binary_id.as_ref().unwrap();
    let origin = image.member.origin_id.as_ref().unwrap();
    let file = root
        .join("origins")
        .join(&origin[..2])
        .join(format!("{origin}.json"));
    let handle = fs::File::open(&file)?;
    let record = fs::read(&file)?;
    let before = handle.metadata()?;
    let second = analyze()?;
    assert_eq!(second.images[0].member.origin_id.as_ref(), Some(origin));
    assert_eq!(second.images[0].binary_id.as_ref(), Some(child));
    let after = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(before.ino(), after.ino());
    }
    assert_eq!(before.modified()?, after.modified()?);
    drop(handle);
    fs::write(&file, b"{}")?;
    assert!(store::read_child_origin(&root, origin).is_err());
    let repaired = analyze()?;
    assert_eq!(repaired.images[0].member.origin_id.as_ref(), Some(origin));
    assert_eq!(fs::read(&file)?, record);
    assert_eq!(
        store::read_child_origin(&root, origin)?["binary_id"],
        *child
    );
    // A matching name and size are insufficient to reuse a snapshot.
    let old = store::open_snapshot(&root, child)?;
    fs::rename(&old, scratch.path().join("intact"))?;
    fs::write(&old, vec![0; app.len()])?;
    let repaired = analyze()?;
    assert_eq!(repaired.status, Status::Complete);
    assert_eq!(repaired.images[0].binary_id.as_ref(), Some(child));
    assert_eq!(fs::read(store::open_snapshot(&root, child)?)?, app);
    assert_eq!(fs::read(old)?, vec![0; app.len()]);
    Ok(())
}

#[test]
fn a_verified_child_never_masks_a_bad_crc_in_a_new_parent() -> Result<()> {
    let scratch = Scratch::new("apple-replay-crc");
    let library = image(CPU_ARM64, true, &[]);
    for deflate in [false, true] {
        let mut archive = zip_archive(&[(LIB, &library)], deflate);
        let (root, id) = save(&scratch, &archive)?;
        let page = Request::default().analyze(&root, &id)?;
        let child = page.images[0].binary_id.as_ref().unwrap();
        assert_eq!(fs::read(store::open_snapshot(&root, child)?)?, library);
        let directory = archive
            .windows(4)
            .rposition(|s| s == b"PK\x01\x02")
            .unwrap();
        assert_eq!(&archive[..4], b"PK\x03\x04");
        assert_eq!(&archive[14..18], &archive[directory + 16..directory + 20]);
        archive[14] ^= 0x80;
        archive[directory + 16] ^= 0x80;
        let (_, damaged) = save(&scratch, &archive)?;
        assert_ne!(id, damaged);
        let failed = Request::default().analyze(&root, &damaged)?;
        assert_eq!(failed.images.len(), 1);
        assert_eq!(failed.images[0].status, Status::Failed);
        assert!(failed.images[0].member.origin_id.is_none());
        assert!(failed.images[0].binary_id.is_none());
        assert_eq!(fs::read(store::open_snapshot(&root, child)?)?, library);
    }
    Ok(())
}

#[test]
fn streaming_and_buffered_children_preserve_digest_and_zip_coordinates() -> Result<()> {
    let scratch = Scratch::new("apple-stream-boundary");
    let mut lib = image(CPU_ARM64, true, &[]);
    for size in [(1 << 20), (1 << 20) + 1] {
        lib.resize(size, 0xb6);
        let (root, id) = save(&scratch, &zip_archive(&[(LIB, &lib)], true))?;
        let mut saved = None;
        for _ in 0..2 {
            let page = Request::default().analyze(&root, &id)?;
            let member = &page.images[0];
            let key = member.binary_id.as_ref().unwrap();
            let origin = member.member.origin_id.as_ref().unwrap();
            assert_eq!(fs::read(store::open_snapshot(&root, key)?)?, lib);
            let record = store::read_child_origin(&root, origin)?;
            assert_eq!(record["index"], 0);
            assert_eq!(record["size"], size);
            assert_eq!(record["parent_binary_id"], id);
            assert_eq!(record["zip_member"]["name"], LIB);
            assert_eq!(record["binary_id"], *key);
            assert_eq!(saved.get_or_insert_with(|| origin.clone()), origin);
        }
    }
    Ok(())
}

#[test]
fn crc_failure_missing_main_and_unsafe_path_leave_valid_library_readable() -> Result<()> {
    let scratch = Scratch::new("apple-damaged");
    let mut broken = image(CPU_ARM64, true, &[]);
    let marker = b"bad crc marker";
    broken[1600..1600 + marker.len()].copy_from_slice(marker);
    let lib = image(CPU_ARM64, true, &[(0xd, INSTALL)]);
    let mut data = zip_archive(
        &[
            (APP, &info("Missing")),
            ("Payload/Case.app/Frameworks/bad.dylib", &broken),
            ("Payload/Case.app/../../../escape.dylib", &lib),
            (LIB, &lib),
        ],
        false,
    );
    let pos = data
        .windows(marker.len())
        .position(|b| b == marker)
        .unwrap();
    data[pos] ^= 1;
    let (root, id) = save(&scratch, &data)?;
    let page = Request::default().analyze(&root, &id)?;
    assert_eq!(page.status, Status::Partial);
    assert_eq!(page.inventory.unsafe_paths, 1);
    assert_eq!(page.inventory.unavailable, 2);
    assert_eq!(page.images.len(), 3);
    assert_eq!(page.images[0].status, Status::Failed);
    assert!(page.images[0].member.origin_id.is_none());
    assert_eq!(page.images[1].member.name, LIB);
    assert!(page.images[1].binary_id.is_some());
    assert_eq!(page.images[2].member.role, Role::Application);
    assert_eq!(page.images[2].member.zip_index, None);
    assert_eq!(page.images[2].status, Status::Failed);
    assert!(!scratch.path().join("escape.dylib").exists());
    Ok(())
}

#[test]
fn expansion_limit_allows_a_later_small_member_and_reports_the_exclusion() -> Result<()> {
    let scratch = Scratch::new("apple-expansion");
    let lib = image(CPU_ARM64, true, &[]);
    let app = fat_macho(&[(CPU_ARM64, 0, &main_image())]);
    let plist = info("Runner");
    let (root, id) = save(
        &scratch,
        &zip_archive(&[(APP, &plist), (MAIN, &app), (LIB, &lib)], true),
    )?;
    let max = (lib.len() + plist.len()) as u64;
    let page = Request {
        max_expanded_bytes: max,
        ..Default::default()
    }
    .analyze(&root, &id)?;
    assert_eq!(page.inventory.expanded_bytes, max);
    assert_eq!(page.images[0].status, Status::Unsupported);
    assert_eq!(page.images[1].member.name, LIB);
    assert!(page.images[1].member.origin_id.is_some());
    assert_eq!(page.status, Status::Partial);
    Ok(())
}

#[test]
fn undeclared_code_and_nested_plist_fields_cannot_forge_a_main_executable() -> Result<()> {
    let scratch = Scratch::new("apple-no-main");
    let xml=b"<plist><dict><key>Other</key><dict><key>CFBundleExecutable</key><string>Runner</string></dict></dict></plist>";
    let (root, id) = save(
        &scratch,
        &zip_archive(&[(APP, xml), (MAIN, &main_image())], true),
    )?;
    let page = Request::default().analyze(&root, &id)?;
    assert_eq!(page.images[0].member.role, Role::Undeclared);
    assert_eq!(page.inventory.undeclared_images, 1);
    assert_eq!(page.inventory.applications, 0);
    assert_eq!(page.status, Status::Partial);
    let (root, id) = save(
        &scratch,
        &zip_archive(&[("plain.bin", b"arbitrary zip")], false),
    )?;
    let page = Request::default().analyze(&root, &id)?;
    assert_eq!(page.status, Status::Unsupported);
    assert!(page.images.is_empty());
    Ok(())
}

#[test]
fn native_stream_reuses_published_sweeps_after_consumer_interruption() -> Result<()> {
    let scratch = Scratch::new("apple-resume");
    let lib = image(CPU_ARM64, true, &[]);
    let data = zip_archive(
        &[
            (APP, &info("Runner")),
            (MAIN, &main_image()),
            (LIB, &lib),
            ("Payload/Case.app/libCopy.dylib", &lib),
        ],
        true,
    );
    let (root, id) = save(&scratch, &data)?;
    let options = FullOptions::default();
    let mut seen = None;
    let result = options.analyze(&root, &id, |record| {
        if let FullRecord::Image { image } = record {
            let sweep = image.sweep.as_ref().unwrap();
            assert_eq!(sweep.pending, 0);
            assert_ne!(sweep.candidate_count, 0);
            seen = Some(sweep.sweep_id.clone());
            anyhow::bail!("consumer stopped");
        }
        Ok(())
    });
    assert!(result.unwrap_err().to_string().contains("consumer stopped"));
    let mut rows = 0;
    let summary = options.analyze(&root, &id, |record| {
        if let FullRecord::Image { image } = record {
            rows += 1;
            if image.index == 0 {
                assert_eq!(Some(&image.sweep.as_ref().unwrap().sweep_id), seen.as_ref());
                assert!(image.run.is_none());
            }
        }
        Ok(())
    })?;
    assert_eq!(rows, 3);
    assert_eq!((summary.unique_sweeps, summary.repeated_sweeps), (2, 1));
    assert_eq!(summary.native_candidates.pending, 0);
    assert!(summary.native_candidates.total() > 0);
    let again = FullOptions {
        metadata_only: true,
        ..Default::default()
    }
    .analyze(&root, &id, |record| {
        if let FullRecord::Image { image } = record {
            assert!(image.sweep.is_none());
        }
        Ok(())
    })?;
    assert_eq!(again.unique_sweeps, 0);
    Ok(())
}

#[test]
fn rejects_invalid_requests_and_ambiguous_fat_ranges_before_opening_a_view() -> Result<()> {
    let q = Request::default();
    for bad in [
        Request { limit: 0, ..q },
        Request {
            limit: MAX_PAGE + 1,
            ..q
        },
        Request { link_limit: 0, ..q },
        Request {
            max_expanded_bytes: MAX_EXPANDED_BYTES + 1,
            ..q
        },
        Request {
            max_functions: Some(33),
            ..q
        },
    ] {
        assert!(bad.validate().is_err());
    }
    assert!(
        FullOptions {
            workers: 0,
            ..Default::default()
        }
        .validate()
        .is_err()
    );
    let scratch = Scratch::new("apple-overlap");
    let mut fat = fat_macho(&[(CPU_ARM64, 0, &main_image()), (CPU_ARM64, 0, &main_image())]);
    be32(&mut fat, 8 + 20 + 8, 4096);
    let (root, id) = save(&scratch, &fat)?;
    let page = q.analyze(&root, &id)?;
    assert_eq!(page.status, Status::Failed);
    assert_eq!(page.inventory.unique_images, 0);
    assert_eq!(page.images[0].binary_id, None);
    Ok(())
}

#[test]
fn apple_cli_rejects_incompatible_modes_before_snapshotting() -> Result<()> {
    let scratch = Scratch::new("apple-cli-conflicts");
    let input = scratch.file("good.ipa", &zip_archive(&[(MAIN, &main_image())], true));
    let root = scratch.path().join("untouched");
    let id = "0".repeat(64);
    for bad in [
        &["--all", "--offset", "0"][..],
        &["--all", "--limit", "1"],
        &["--all", "--link-offset", "0"],
        &["--all", "--link-limit", "2"],
        &["--all", "--max-functions", "1"],
        &["--metadata-only"],
        &["--metadata-only", "--all", "--workers", "1"],
        &["--metadata-only", "--all", "--candidate-deadline-ms", "1"],
        &["--workers", "1"],
        &["--candidate-deadline-ms", "1"],
        &["--all", "--workers", "0"],
        &["--limit", "0"],
        &["--binary-id", &id],
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_zda"))
            .args(["apple-analyze", "--path"])
            .arg(&input)
            .arg("--store")
            .arg(&root)
            .args(bad)
            .output()?;
        // Clap rejects incompatible options. The shared API validates
        // numeric bounds and the CLI reports those errors as one JSON row.
        if matches!(bad, ["--limit", "0"] | ["--all", "--workers", "0"]) {
            assert_eq!(out.status.code(), Some(1), "{bad:?}");
            let error: serde_json::Value = serde_json::from_slice(&out.stdout)?;
            assert_eq!(error["status"], "error");
            assert!(error["message"].as_str().is_some_and(|s| !s.is_empty()));
        } else {
            assert_eq!(out.status.code(), Some(2), "{bad:?}");
            assert!(out.stdout.is_empty() && !out.stderr.is_empty(), "{bad:?}");
        }
        assert!(!root.exists(), "created a snapshot for {bad:?}");
    }
    Ok(())
}
