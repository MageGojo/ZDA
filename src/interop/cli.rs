// Modified by APIzero for ZDA. See NOTICE.
//! The CLI commands `interop-import` and `interop-export`, and the export
//! entry point both front ends share.

use std::{fs, path::PathBuf};

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::{
    ImportOptions, Input, export,
    model::{Format, parse_hex},
};
use crate::{
    annotations::{Source, tools::Writer},
    onecall::Session,
};

/// Bytes of exported text one MCP page holds.
pub const MAX_EXPORT_PAGE_BYTES: usize = 1024 * 1024;

#[derive(clap::Args, Debug, Clone)]
pub struct ImportArgs {
    /// The file: an IDA .idc or .map, a Ghidra XML export, an nm-style
    /// symbol list, or CSV.
    pub file: PathBuf,
    /// idc, map, ghidra_xml, symbols or csv (default: detected).
    #[arg(long)]
    pub format: Option<String>,
    /// Report what would change and write nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// The image base the file's addresses assume (hex), when the file does
    /// not say or says wrongly.
    #[arg(long)]
    pub image_base: Option<String>,
    /// keep (default): an address that already has another annotated name
    /// or comment keeps it. overwrite: the file's replaces it.
    #[arg(long, default_value = "keep", value_parser = ["keep", "overwrite"])]
    pub on_conflict: String,
    /// Import even when the file does not look like it belongs to this
    /// binary.
    #[arg(long)]
    pub allow_other_binary: bool,
    /// Also keep names equal to the image's own name for the address.
    #[arg(long)]
    pub keep_observed: bool,
    /// apply (default): a function prototype whose every type is known is
    /// also saved as a type with source imported, so decompile shows it.
    /// text: prototypes are kept as text only.
    #[arg(long, default_value = "apply", value_parser = ["apply", "text"])]
    pub types: String,
    /// user (default for the CLI) or agent.
    #[arg(long, default_value = "user", value_parser = ["user", "agent"])]
    pub by: String,
    /// Apply only if the annotations are still at this revision.
    #[arg(long)]
    pub expected_revision: Option<u64>,
}

impl ImportArgs {
    pub fn options(&self) -> Result<ImportOptions> {
        Ok(ImportOptions {
            types: self.types.parse()?,
            format: self.format.as_deref().map(Format::parse).transpose()?,
            dry_run: self.dry_run,
            image_base: parse_base(self.image_base.as_deref())?,
            overwrite: self.on_conflict == "overwrite",
            allow_other_binary: self.allow_other_binary,
            keep_observed: self.keep_observed,
            writer: Writer {
                by: self.by.parse::<Source>()?,
                author: None,
                expected_revision: self.expected_revision,
            },
        })
    }
}

pub fn parse_base(text: Option<&str>) -> Result<Option<u64>> {
    text.map(|text| {
        parse_hex(text).with_context(|| {
            format!("image_base must be hexadecimal, as 0x140000000, not {text:?}")
        })
    })
    .transpose()
}

pub fn import(session: &Session<'_>, args: &ImportArgs) -> Result<Value> {
    super::import(session, &Input::File(&args.file), &args.options()?)
}

#[derive(clap::Args, Debug, Clone)]
pub struct ExportArgs {
    /// idapython, ghidra_script, map, symbols or csv.
    #[arg(long)]
    pub format: String,
    /// Write the text to this file (for ghidra_script, the file stem is the
    /// Java class name). Without it the text is in the reply.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

pub use super::{page, render};

/// The MCP export: one page, `revision` pinning the state between pages.
pub fn export_page(
    session: &Session<'_>,
    format: Format,
    offset: usize,
    revision: Option<u64>,
) -> Result<Value> {
    let class = export::java_class(None);
    let (mut reply, text) = render(session, format, &class)?;
    if let Some(expected) = revision
        && reply["revision"] != json!(expected)
    {
        return Ok(json!({
            "status": "conflict",
            "binary_id": session.binary_id,
            "revision": reply["revision"],
            "expected_revision": expected,
            "message": "The annotations changed between pages. Start again at offset 0.",
        }));
    }
    let (page, next) = page(&text, offset, MAX_EXPORT_PAGE_BYTES)?;
    reply["offset"] = json!(offset);
    reply["next_offset"] = json!(next);
    reply["text"] = json!(page);
    if next.is_some() {
        reply["note"] = json!(
            "One page of the text. Repeat with offset set to next_offset and revision set to this revision, and join the pages' text."
        );
    }
    Ok(reply)
}

pub fn export_command(session: &Session<'_>, args: &ExportArgs) -> Result<Value> {
    let format = Format::parse(&args.format)?;
    let class = export::java_class(
        args.out
            .as_ref()
            .and_then(|path| path.file_stem())
            .and_then(|stem| stem.to_str()),
    );
    let (mut reply, text) = render(session, format, &class)?;
    match &args.out {
        Some(path) => {
            // A script a person runs in another tool: not into a directory
            // where another user can put a different file under its name.
            #[cfg(target_os = "macos")]
            let _directory =
                crate::macos_path_trust::admit_output_parent(path, "interop export directory")?;
            fs::write(path, text.as_bytes())
                .with_context(|| format!("writing {}", path.display()))?;
            reply["path"] = json!(path);
        }
        None => reply["text"] = json!(text),
    }
    Ok(reply)
}
