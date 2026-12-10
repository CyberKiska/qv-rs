//! Remove one managed stage from a directory without an active publisher.
//! Cwd is a directory handle here. The binary exits after this operation.
use super::super::super::v3_fs::CREATE_STAGE_PREFIX;
use super::{explicit_path, refuse, CliContext, OutputParent, STAGING_PREFIX};
use anyhow::Result;
use std::fs::{self, File};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn changed() -> anyhow::Error {
    refuse("clean-orphan: stage layout, mode, owner or identity changed")
}

pub(in super::super) fn clean(path: &Path, ctx: CliContext) -> Result<()> {
    let path = explicit_path(path, "stage")?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(changed)?;
    // A restore stage holds one output or a tree; a creation stage holds one output.
    let suffix = [super::tree::PREFIX, STAGING_PREFIX, CREATE_STAGE_PREFIX]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
        .ok_or_else(changed)?;
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(refuse(
            "clean-orphan: expected an exact versioned Rust stage name",
        ));
    }
    let parent = OutputParent::open(path.parent().ok_or_else(changed)?)?;
    // Anonymous pipe inodes are owned by the creating process on these targets.
    // A read-only operation establishes the caller's filesystem uid.
    let (own_pipe, _writer) = std::io::pipe()?;
    let owner = File::from(OwnedFd::from(own_pipe)).metadata()?.uid();
    if parent.owner != owner {
        return Err(changed());
    }
    parent.directory.try_lock().map_err(|_| {
        refuse("clean-orphan: output directory has an active transaction or cannot be locked")
    })?;
    parent.enter()?;
    let stage = OutputParent::open(Path::new(name))?;
    if stage.owner != owner {
        return Err(changed());
    }
    super::tree::clean_contents(&stage.directory, name).map_err(|_| changed())?;
    if !stage.matches(&fs::symlink_metadata(name)?) {
        return Err(changed());
    }
    qvault_directory::remove(&parent.directory, name.as_ref(), true)?;
    parent.directory.sync_all()?;
    if ctx.json {
        println!(
            "{}",
            serde_json::json!({"command":"v3 clean-orphan","ok":true,"cliSchemaVersion":1,"cleanup":"complete"})
        );
    } else if !ctx.quiet {
        println!("Removed abandoned Rust stage.");
    }
    Ok(())
}
