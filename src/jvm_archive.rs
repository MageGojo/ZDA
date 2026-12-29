// Modified by apizero for ZDA. See NOTICE.
//! Class inventory in central-directory order for JVM sweeps.

use std::{
    fs::OpenOptions,
    io::{self, Read},
    path::Path,
};

#[cfg(feature = "archive")]
use anyhow::Context;
use anyhow::Result;
use serde::{Deserialize, Serialize};
#[cfg(feature = "archive")]
use zip::{
    ZipReadOptions,
    read::{ArchiveOffset, Config as ZipConfig},
    result::ZipError,
    unstable::read::ZipIterable,
};

#[cfg(feature = "archive")]
use crate::{artifact::MAX_CLASS_BYTES, store};
use crate::{
    artifact::{self, ArtifactKind},
    jvm::JvmError,
    jvm_store::{self, JvmInputCache},
    store::checked_file,
};

#[cfg(feature = "archive")]
const MAX_EXPANDED_CLASS_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const MAX_ARCHIVE_ENTRIES: usize = 1_000_000;
// Admit the stock java.base module while retaining independent member,
// path, byte, plan size and method limits.
pub(crate) const MAX_CLASSES: usize = 8_192;
pub(crate) const MAX_ENTRY_NAME_BYTES: usize = 4_096;
pub(crate) const MAX_TOTAL_NAME_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ClassMember {
    pub entry_index: Option<usize>,
    pub entry_name: Option<String>,
    pub binary_id: Option<String>,
    pub method_count: usize,
    pub issue: Option<MemberIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MemberIssue {
    Unsupported(String),
    Failed(String),
}

#[cfg(feature = "archive")]
/// Tag only errors *from the decoder* as member damage. The same error
/// kinds from a failed staging write or a corrupt store must abort preparation.
struct ClassStream<'a> {
    reader: &'a mut dyn Read,
    remaining: u64,
    issue: Option<MemberIssue>,
}

#[cfg(feature = "archive")]
fn damaged_payload(error: &io::Error) -> bool {
    error.raw_os_error().is_none()
        && matches!(
            error.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput | io::ErrorKind::UnexpectedEof
        )
}

#[cfg(feature = "archive")]
impl Read for ClassStream<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self.reader.read(out) {
            Ok(n)
                if n as u64 > self.remaining
                    || (n == 0 && self.remaining > 0 && !out.is_empty()) =>
            {
                let message = "decoded class length disagrees with ZIP directory";
                self.issue = Some(MemberIssue::Failed(message.into()));
                Err(io::Error::new(io::ErrorKind::InvalidData, message))
            }
            Ok(n) => {
                self.remaining -= n as u64;
                Ok(n)
            }
            Err(error) => {
                if damaged_payload(&error) {
                    self.issue = Some(MemberIssue::Failed(format!(
                        "class ZIP checksum or decoding failed: {}",
                        error.to_string().chars().take(96).collect::<String>()
                    )));
                }
                Err(error)
            }
        }
    }
}

pub(crate) fn inventory(
    cache: &JvmInputCache,
    root: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<Vec<ClassMember>> {
    let mut reader = checked_file(path, OpenOptions::new().read(true))?;
    let mut signature = [0; 4];
    if let Err(error) = reader.read_exact(&mut signature) {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            return Err(unsupported(
                "input is too short for a JVM class, ZIP, or JMOD",
            ));
        }
        return Err(error.into());
    }
    if &signature == b"\xca\xfe\xba\xbe" && artifact::kind(path)? == ArtifactKind::JavaClass {
        let mut member = ClassMember {
            entry_index: None,
            entry_name: None,
            binary_id: None,
            method_count: 0,
            issue: None,
        };
        inspect_class(&mut member, cache, root, binary_id, path)?;
        return Ok(vec![member]);
    }
    #[cfg(not(feature = "archive"))]
    return Err(unsupported(
        "expected a JVM class file. JAR/JMOD inputs require the 'archive' feature",
    ));
    #[cfg(feature = "archive")]
    archive_inventory(cache, root, reader, signature)
}

#[cfg(feature = "archive")]
fn archive_inventory(
    cache: &JvmInputCache,
    root: &Path,
    reader: std::fs::File,
    signature: [u8; 4],
) -> Result<Vec<ClassMember>> {
    let archive_offset = match &signature {
        artifact::JMOD_MAGIC => ArchiveOffset::Known(4),
        b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08" => ArchiveOffset::Detect,
        _ => {
            return Err(unsupported(
                "input is outside JVM class, ZIP, and JMOD formats",
            ));
        }
    };
    let mut archive = ZipIterable::try_new(reader, ZipConfig { archive_offset })?
        .enforce_header_consistency(true);
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(unsupported(format!(
            "JVM archive exceeds {MAX_ARCHIVE_ENTRIES} directory entries"
        )));
    }
    // Only a directory larger than the class limit needs a counting pass.
    // Reject it before publishing thousands of child snapshots. Other
    // resources do not consume the class allowance.
    if archive.len() > MAX_CLASSES {
        let mut classes = 0usize;
        for entry in archive.files()? {
            let entry = entry?;
            if !entry.is_dir() && entry.name()?.ends_with(".class") {
                classes += 1;
                if classes > MAX_CLASSES {
                    return Err(unsupported(format!(
                        "JVM archive exceeds {MAX_CLASSES} class members"
                    )));
                }
            }
        }
    }
    let mut members = Vec::new();
    let mut expanded_bytes = 0;
    let mut name_bytes = 0;
    let entries = archive.files()?;
    let options = ZipReadOptions::default();
    for index in 0..entries.len() {
        let entry = entries
            .next()
            .context("ZIP directory ended before its declared entry count")?
            .with_context(|| format!("reading ZIP directory entry {index}"))?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name()?;
        if !name.ends_with(".class") {
            continue;
        }
        if name.len() > MAX_ENTRY_NAME_BYTES || entry.name_raw().len() > MAX_ENTRY_NAME_BYTES {
            return Err(unsupported(format!(
                "JVM archive member {index} path exceeds {MAX_ENTRY_NAME_BYTES} bytes"
            )));
        }
        name_bytes += name.len();
        if name_bytes > MAX_TOTAL_NAME_BYTES {
            return Err(unsupported(format!(
                "JVM archive class paths exceed {MAX_TOTAL_NAME_BYTES} bytes in total"
            )));
        }
        if members.len() == MAX_CLASSES {
            return Err(unsupported(format!(
                "JVM archive exceeds {MAX_CLASSES} class members"
            )));
        }
        let mut member = ClassMember {
            entry_index: Some(index),
            entry_name: Some(name.into_owned()),
            binary_id: None,
            method_count: 0,
            issue: None,
        };
        let size = entry.size();
        if size > MAX_CLASS_BYTES {
            member.issue = Some(MemberIssue::Unsupported(format!(
                "JVM archive member {index} exceeds {MAX_CLASS_BYTES} expanded bytes"
            )));
            members.push(member);
            continue;
        }
        expanded_bytes += size;
        if expanded_bytes > MAX_EXPANDED_CLASS_BYTES {
            return Err(unsupported(format!(
                "JVM archive classes exceed {MAX_EXPANDED_CLASS_BYTES} expanded bytes in total"
            )));
        }
        match entry.with_reader(entries.reader_mut(), options.clone()) {
            Ok(mut reader) => {
                let mut stream = ClassStream {
                    reader: &mut reader,
                    remaining: size,
                    issue: None,
                };
                match store::snapshot_zip_stream(root, &mut stream, size) {
                    Ok(snapshot) => inspect_class(
                        &mut member,
                        cache,
                        root,
                        &snapshot.binary_id,
                        &snapshot.path,
                    )?,
                    Err(error) => {
                        if let Some(issue) = stream.issue {
                            member.issue = Some(issue);
                        } else {
                            return Err(error).with_context(|| {
                                format!("materializing JVM archive member {index}")
                            });
                        }
                    }
                }
            }
            Err(ZipError::InvalidArchive(_)) => {
                member.issue = Some(MemberIssue::Failed("invalid class ZIP member".into()));
            }
            Err(ZipError::Io(error)) if damaged_payload(&error) => {
                member.issue = Some(MemberIssue::Failed("invalid class ZIP payload".into()));
            }
            Err(
                error @ (ZipError::UnsupportedArchive(_)
                | ZipError::CompressionMethodNotSupported(_)),
            ) => {
                member.issue = Some(MemberIssue::Unsupported(error.to_string()));
            }
            Err(error) => {
                return Err(error).with_context(|| format!("opening JVM archive member {index}"));
            }
        }
        members.push(member);
    }
    Ok(members)
}

fn inspect_class(
    member: &mut ClassMember,
    cache: &JvmInputCache,
    root: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<()> {
    member.binary_id = Some(binary_id.to_owned());
    match jvm_store::sweep_method_count(cache, root, binary_id, path)? {
        Ok(count) => member.method_count = count,
        Err(JvmError::Unsupported(message)) => {
            member.issue = Some(MemberIssue::Unsupported(message))
        }
        Err(JvmError::Malformed(message)) => member.issue = Some(MemberIssue::Failed(message)),
    }
    Ok(())
}

fn unsupported(message: impl Into<String>) -> anyhow::Error {
    io::Error::new(io::ErrorKind::Unsupported, message.into()).into()
}

#[cfg(feature = "archive")]
#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::{Cursor, Write},
        time::SystemTime,
    };

    use anyhow::ensure;
    use zip::{ZipWriter, write::SimpleFileOptions};

    use super::*;
    use crate::jvm::tests::class_with_method;

    #[test]
    fn only_decoding_and_size_errors_mark_the_current_class() {
        for size in [2, 3, 4] {
            let mut reader = &b"abc"[..];
            let mut stream = ClassStream {
                reader: &mut reader,
                remaining: size,
                issue: None,
            };
            assert_eq!(stream.read(&mut []).unwrap(), 0);
            let result = stream.read_to_end(&mut Vec::new());
            assert_eq!(result.is_err(), size != 3);
            assert_eq!(stream.issue.is_some(), size != 3);
        }

        struct Denied;
        impl Read for Denied {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
        let mut stream = ClassStream {
            reader: &mut Denied,
            remaining: 1,
            issue: None,
        };
        assert_eq!(
            stream.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(stream.issue.is_none());
        assert!(!damaged_payload(&io::Error::from_raw_os_error(22)));
    }

    #[test]
    fn inventory_keeps_multi_release_and_duplicate_members() -> Result<()> {
        let class = class_with_method(b"()V", &[0xb1], &[0, 0, 0, 0]);
        let second_class = class_with_method(b"()I", &[3, 0xac], &[0, 0, 0, 0]);
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, body) in [
            ("ignored.jar", &b"PK\x03\x04"[..]),
            ("../A.class", &class),
            ("META-INF/versions/21/A.class", &second_class),
            ("../B.class", &second_class),
            ("Broken.class", &b"truncated"[..]),
        ] {
            zip.start_file(name, SimpleFileOptions::default())?;
            zip.write_all(body)?;
        }
        let mut bytes = zip.finish()?.into_inner();
        // The ZIP writer forbids duplicate names. Rename the second member in
        // both headers, leaving its distinct payload and archive index intact.
        let renamed: Vec<_> = bytes
            .windows(b"../B.class".len())
            .enumerate()
            .filter_map(|(offset, value)| (value == b"../B.class").then_some(offset))
            .collect();
        ensure!(
            renamed.len() == 2,
            "expected local and central fixture names"
        );
        for offset in renamed {
            bytes[offset + 3] = b'A';
        }

        let directory = std::env::temp_dir().join(format!(
            "zda-jvm-inventory-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir(&directory)?;
        let result = (|| -> Result<()> {
            let root = directory.join("store");
            let path = directory.join("fixture");
            let cache = JvmInputCache::default();
            for prefix in [&b""[..], &b"JM\x01\x00"[..]] {
                fs::write(&path, [prefix, &bytes].concat())?;
                let snapshot = store::snapshot_input(&path, &root, 1024 * 1024)?;
                let members = inventory(&cache, &root, &snapshot.binary_id, &snapshot.path)?;
                assert_eq!(
                    members
                        .iter()
                        .map(|member| (
                            member.entry_index,
                            member.entry_name.as_deref(),
                            member.method_count,
                        ))
                        .collect::<Vec<_>>(),
                    [
                        (Some(1), Some("../A.class"), 1),
                        (Some(2), Some("META-INF/versions/21/A.class"), 1),
                        (Some(3), Some("../A.class"), 1),
                        (Some(4), Some("Broken.class"), 0),
                    ],
                );
                assert_ne!(members[0].binary_id, members[2].binary_id);
                assert_eq!(members[1].binary_id, members[2].binary_id);
                assert!(matches!(&members[3].issue, Some(MemberIssue::Failed(_))));
                let broken_id = members[3]
                    .binary_id
                    .as_deref()
                    .context("broken member ID")?;
                assert_eq!(
                    fs::read(store::open_snapshot(&root, broken_id)?)?,
                    b"truncated"
                );
            }
            fs::write(&path, &class)?;
            let snapshot = store::snapshot_input(&path, &root, 1024 * 1024)?;
            let members = inventory(&cache, &root, &snapshot.binary_id, &snapshot.path)?;
            assert_eq!(members.len(), 1);
            assert_eq!(members[0].entry_index, None);
            assert_eq!(members[0].entry_name, None);
            assert_eq!(
                members[0].binary_id.as_deref(),
                Some(snapshot.binary_id.as_str())
            );
            assert_eq!(members[0].method_count, 1);
            Ok(())
        })();
        // The store publishes readonly snapshots, which need clearing on Windows.
        #[cfg(windows)]
        for shard in fs::read_dir(directory.join("store/objects"))?.flatten() {
            for object in fs::read_dir(shard.path())?.flatten() {
                for file in fs::read_dir(object.path())?.flatten() {
                    let mut permissions = file.metadata()?.permissions();
                    permissions.set_readonly(false);
                    fs::set_permissions(file.path(), permissions)?;
                }
            }
        }
        let _ = fs::remove_dir_all(directory);
        result
    }
}
