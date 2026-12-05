//! Remove one managed stage from a directory without an active publisher.
//! Cwd is a directory handle here. The binary exits after this operation.
use super::{explicit_path, refuse, CliContext, OutputParent, SpoolPurpose, STAGING_PREFIX};
use anyhow::Result;
use std::fs::{self, File, Metadata};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn changed() -> anyhow::Error {
    refuse("clean-orphan: stage layout, mode, owner or identity changed")
}

fn same_private_file(name: &Path, initial: &Metadata, owner: u32) -> bool {
    fs::symlink_metadata(name).is_ok_and(|m| {
        m.is_file()
            && m.uid() == owner
            && m.mode() & 0o077 == 0
            && m.dev() == initial.dev()
            && m.ino() == initial.ino()
    })
}

fn enter_parent(expected: &OutputParent) -> Result<()> {
    std::env::set_current_dir("..")?;
    if !expected.matches(&fs::metadata(".")?) {
        return Err(changed());
    }
    Ok(())
}

pub(in super::super) fn clean(path: &Path, ctx: CliContext) -> Result<()> {
    let path = explicit_path(path, "stage")?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(changed)?;
    let tree = name.starts_with(super::tree::PREFIX);
    let suffix = name
        .strip_prefix(if tree {
            super::tree::PREFIX
        } else {
            STAGING_PREFIX
        })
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
    if tree {
        super::tree::clean_contents(&stage.directory, name)?;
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
            println!("Removed abandoned Rust restore stage.");
        }
        return Ok(());
    }
    stage.enter()?;

    // Preflight the complete two-level grammar. No recursion or arbitrary name
    // is admitted, and no name is removed before the preflight succeeds.
    let output = Path::new("output.stage");
    let mut staged_file = None;
    let mut spools = None;
    for (i, entry) in fs::read_dir(".")?.enumerate() {
        if i >= 2 {
            return Err(changed());
        }
        match entry?.file_name().to_str() {
            Some("output.stage") => {
                let m = fs::symlink_metadata(output)?;
                if !same_private_file(output, &m, owner) {
                    return Err(changed());
                }
                staged_file = Some(m);
            }
            Some("spools") => {
                let dir = OutputParent::open(Path::new("spools"))?;
                if dir.owner != owner {
                    return Err(changed());
                }
                spools = Some(dir);
            }
            _ => return Err(changed()),
        }
    }
    if let Some(spools) = spools {
        let allowed = [
            SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            SpoolPurpose::ValidatedQvrpBeforeStage12Release,
        ]
        .map(|p| format!("{}-0.spool", p.as_str()));
        spools.enter()?;
        let mut files = Vec::new();
        for (i, entry) in fs::read_dir(".")?.enumerate() {
            if i >= allowed.len() {
                return Err(changed());
            }
            let entry = entry?;
            let name = entry.file_name().into_string().map_err(|_| changed())?;
            let m = fs::symlink_metadata(&name)?;
            if !allowed.contains(&name) || !same_private_file(Path::new(&name), &m, owner) {
                return Err(changed());
            }
            files.push((name, m));
        }
        for (name, m) in files {
            if !same_private_file(Path::new(&name), &m, owner) {
                return Err(changed());
            }
            fs::remove_file(name)?;
        }
        enter_parent(&stage)?;
        if !spools.matches(&fs::symlink_metadata("spools")?) {
            return Err(changed());
        }
        fs::remove_dir("spools")?;
    }
    if let Some(m) = staged_file {
        if !same_private_file(output, &m, owner) {
            return Err(changed());
        }
        fs::remove_file(output)?;
    }
    enter_parent(&parent)?;
    if !stage.matches(&fs::symlink_metadata(name)?) {
        return Err(changed());
    }
    fs::remove_dir(name)?;
    parent.directory.sync_all()?;
    if ctx.json {
        println!(
            "{}",
            serde_json::json!({"command":"v3 clean-orphan","ok":true,"cliSchemaVersion":1,"cleanup":"complete"})
        );
    } else if !ctx.quiet {
        println!("Removed abandoned Rust restore stage.");
    }
    Ok(())
}
