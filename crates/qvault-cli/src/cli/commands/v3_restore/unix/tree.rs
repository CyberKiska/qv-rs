//! The encrypted scratch is separate. This directory may contain plaintext
//! only after recovery has authenticated the entire representation.
use super::{MetadataExt, SpoolPurpose};
use qvault_core::v3::digest::begin_representation_entry_digest;
use qvault_core::v3::m2::validate_portable_entry_name;
use qvault_directory as at;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

pub(super) const PREFIX: &str = ".qv-v3-tree-v1-";
pub(super) const FILES: usize = 128;
const DIRS: usize = 512;
const MAX_PLAN: u64 = 1024 * 1024;
const ROOT: &str = "tree";
const PLAN: &str = "names";
type Identity = (u64, u64);
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn identity(f: &File) -> io::Result<Identity> {
    let m = f.metadata()?;
    Ok((m.dev(), m.ino()))
}
fn private(file: &File, owner: u32, dir: bool) -> io::Result<()> {
    private_with_links(file, owner, dir, 1)
}
fn private_with_links(file: &File, owner: u32, dir: bool, max_links: u64) -> io::Result<()> {
    let m = file.metadata()?;
    if m.uid() != owner
        || m.mode() & 0o077 != 0
        || (dir && !m.is_dir())
        || (!dir && (!m.is_file() || !(1..=max_links).contains(&m.nlink())))
    {
        return Err(invalid());
    }
    at::no_extended_acl(file)
}
fn directory_and_leaf(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}
fn header(stage: &File, stage_name: &str) -> io::Result<String> {
    let (dev, ino) = identity(stage)?;
    Ok(format!("QV-DIRECTORY-PLAN-1 {stage_name} {dev} {ino}\n"))
}

#[derive(Default)]
pub(super) struct Layout {
    files: BTreeSet<String>,
    // Each directory maps its exact spelling to its immediate children.
    dirs: BTreeMap<String, BTreeSet<String>>,
    folded: BTreeMap<String, String>,
    receipts: BTreeMap<String, Identity>,
}
impl Layout {
    pub(super) fn add(&mut self, path: &str) -> io::Result<()> {
        validate_portable_entry_name(path).map_err(|_| invalid())?;
        if self.files.len() >= FILES || self.files.last().is_some_and(|p| p.as_str() >= path) {
            return Err(invalid());
        }
        self.dirs.entry(String::new()).or_default();
        let mut parent = String::new();
        let mut segments = path.split('/').peekable();
        while let Some(segment) = segments.next() {
            let current = if parent.is_empty() {
                segment.to_owned()
            } else {
                format!("{parent}/{segment}")
            };
            let spelling = self
                .folded
                .entry(current.to_ascii_lowercase())
                .or_insert_with(|| current.clone());
            if *spelling != current || self.files.contains(&current) {
                return Err(invalid());
            }
            self.dirs
                .get_mut(&parent)
                .ok_or_else(invalid)?
                .insert(segment.to_owned());
            if segments.peek().is_some() {
                self.dirs.entry(current.clone()).or_default();
            } else if self.dirs.contains_key(&current) {
                return Err(invalid());
            }
            parent = current;
        }
        if self.dirs.len() > DIRS {
            return Err(invalid());
        }
        self.files.insert(path.to_owned());
        Ok(())
    }
}

fn walk(
    root: &File,
    name: &str,
    owner: u32,
    dirs: &BTreeMap<String, Identity>,
) -> io::Result<File> {
    let mut file = root.try_clone()?;
    let mut path = String::new();
    for component in name.split('/').filter(|s| !s.is_empty()) {
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(component);
        file = at::directory(&file, component.as_ref())?;
        private(&file, owner, true)?;
        if dirs.get(&path) != Some(&identity(&file)?) {
            return Err(invalid());
        }
    }
    Ok(file)
}

// Give even an empty object its inode receipt before it acquires an archive name.
// A kill between creation and rename can leave only the empty fixed-name pending object.
fn provision(
    stage: &File,
    plan: &mut File,
    parent: &File,
    name: &str,
    path: &str,
    dir: bool,
) -> io::Result<File> {
    let pending = OsStr::new("pending");
    let file = if dir {
        at::make_directory(stage, pending)?
    } else {
        at::make_file(stage, pending)?
    };
    private(&file, stage.metadata()?.uid(), dir)?;
    let (dev, ino) = identity(&file)?;
    writeln!(plan, "{} {dev} {ino} {path}", if dir { "D" } else { "F" })?;
    plan.sync_all()?;
    at::rename_exclusive(stage, pending, parent, name.as_ref())?;
    Ok(file)
}

pub(super) struct Tree {
    stage: File,
    root: File,
    plan: File,
    owner: u32,
    layout: Layout,
    dirs: BTreeMap<String, Identity>,
    files: BTreeMap<String, (Identity, u64, [u8; 64])>,
}
impl Tree {
    pub(super) fn create(stage: File, stage_name: &str) -> io::Result<Self> {
        let owner = stage.metadata()?.uid();
        private(&stage, owner, true)?;
        let mut plan = at::make_file(&stage, PLAN.as_ref())?;
        private(&plan, owner, false)?;
        plan.write_all(header(&stage, stage_name)?.as_bytes())?;
        plan.sync_all()?;
        let root = provision(&stage, &mut plan, &stage, ROOT, "@", true)?;
        private(&root, owner, true)?;
        stage.sync_all()?;
        let dirs = BTreeMap::from([(String::new(), identity(&root)?)]);
        Ok(Self {
            stage,
            root,
            plan,
            owner,
            layout: Layout::default(),
            dirs,
            files: BTreeMap::new(),
        })
    }

    pub(super) fn entry(
        &mut self,
        path: &str,
        expected: u64,
        digest: [u8; 64],
    ) -> io::Result<File> {
        self.layout.add(path)?;
        // A truncated final line after a kill never licenses object removal.
        writeln!(self.plan, "P {path}")?;
        self.plan.sync_all()?;
        let (parent, leaf) = directory_and_leaf(path);
        let mut key = String::new();
        let mut directory = self.root.try_clone()?;
        for component in parent.split('/').filter(|s| !s.is_empty()) {
            if !key.is_empty() {
                key.push('/');
            }
            key.push_str(component);
            directory = if let Some(expected) = self.dirs.get(&key) {
                let child = at::directory(&directory, component.as_ref())?;
                if identity(&child)? != *expected {
                    return Err(invalid());
                }
                child
            } else {
                let child = provision(
                    &self.stage,
                    &mut self.plan,
                    &directory,
                    component,
                    &key,
                    true,
                )?;
                self.dirs.insert(key.clone(), identity(&child)?);
                child
            };
            private(&directory, self.owner, true)?;
        }
        let file = provision(&self.stage, &mut self.plan, &directory, leaf, path, false)?;
        private(&file, self.owner, false)?;
        self.files
            .insert(path.to_owned(), (identity(&file)?, expected, digest));
        Ok(file)
    }

    pub(super) fn check_and_commit(&self, parent: &File, target: &OsStr) -> io::Result<File> {
        if identity(&at::directory(&self.stage, ROOT.as_ref())?)? != identity(&self.root)? {
            return Err(invalid());
        }
        for name in self.dirs.keys() {
            let directory = walk(&self.root, name, self.owner, &self.dirs)?;
            let found = at::names(&directory, FILES + DIRS)?
                .into_iter()
                .map(|s| s.into_string().map_err(|_| invalid()))
                .collect::<io::Result<BTreeSet<_>>>()?;
            if self.layout.dirs.get(name) != Some(&found) {
                return Err(invalid());
            }
            directory.sync_all()?;
        }
        let mut buffer = Zeroizing::new(vec![0u8; 65_536]);
        for (name, (id, length, expected)) in &self.files {
            let (dir, leaf) = directory_and_leaf(name);
            let directory = walk(&self.root, dir, self.owner, &self.dirs)?;
            let mut file = at::regular(&directory, leaf.as_ref())?;
            private(&file, self.owner, false)?;
            if identity(&file)? != *id {
                return Err(invalid());
            }
            verify_contents(&mut file, *length, expected, &mut buffer)?;
        }
        let committed = at::directory(&self.stage, ROOT.as_ref())?;
        if identity(&committed)? != identity(&self.root)? {
            return Err(invalid());
        }
        at::rename_exclusive(&self.stage, ROOT.as_ref(), parent, target)?;
        Ok(committed)
    }
}

pub(super) fn verify_contents(
    file: &mut File,
    length: u64,
    expected: &[u8; 64],
    buffer: &mut [u8],
) -> io::Result<()> {
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let before = file.metadata()?;
    if before.len() != length || before.nlink() != 1 {
        return Err(invalid());
    }
    let mut digest = begin_representation_entry_digest(length).map_err(|_| invalid())?;
    let mut remaining = length;
    while remaining != 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..count])?;
        digest.update(&buffer[..count]).map_err(|_| invalid())?;
        remaining -= count as u64;
    }
    let after = file.metadata()?;
    if before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || after.len() != length
        || digest.finalize().map_err(|_| invalid())? != *expected
    {
        return Err(invalid());
    }
    Ok(())
}

fn read_layout(
    stage: &File,
    stage_name: &str,
    owner: u32,
    tree_exists: bool,
) -> io::Result<Layout> {
    let mut layout = Layout::default();
    layout.dirs.insert(String::new(), BTreeSet::new());
    let plan = match at::regular(stage, PLAN.as_ref()) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound && !tree_exists => return Ok(layout),
        Err(e) => return Err(e),
    };
    private(&plan, owner, false)?;
    if plan.metadata()?.len() > MAX_PLAN {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    plan.take(MAX_PLAN + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PLAN {
        return Err(invalid());
    }
    let h = header(stage, stage_name)?;
    if !tree_exists && h.as_bytes().starts_with(&bytes) {
        return Ok(layout);
    }
    let rest = bytes.strip_prefix(h.as_bytes()).ok_or_else(invalid)?;
    for line in rest.split_inclusive(|b| *b == b'\n') {
        if let Some(bytes) = line.strip_suffix(b"\n") {
            let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
            if let Some(path) = text.strip_prefix("P ") {
                layout.add(path)?;
            } else {
                let parts: Vec<_> = text.splitn(4, ' ').collect();
                let [kind, dev, ino, path] = parts.as_slice() else {
                    return Err(invalid());
                };
                let allowed = match *kind {
                    "D" => *path == "@" || layout.dirs.contains_key(*path),
                    "F" => layout.files.contains(*path),
                    _ => false,
                };
                let id = (
                    dev.parse().map_err(|_| invalid())?,
                    ino.parse().map_err(|_| invalid())?,
                );
                if !allowed || layout.receipts.insert((*path).into(), id).is_some() {
                    return Err(invalid());
                }
            }
        }
    }
    Ok(layout)
}

struct Removal {
    path: String,
    id: Identity,
    dir: bool,
}
impl Removal {
    fn new(path: String, object: &File, dir: bool) -> io::Result<Self> {
        Ok(Self {
            path,
            id: identity(object)?,
            dir,
        })
    }
    fn unlink(
        &self,
        stage: &File,
        owner: u32,
        dirs: &BTreeMap<String, Identity>,
    ) -> io::Result<()> {
        let (dir, name) = directory_and_leaf(&self.path);
        let parent = walk(stage, dir, owner, dirs)?;
        let current = if self.dir {
            at::directory(&parent, name.as_ref())?
        } else {
            at::regular(&parent, name.as_ref())?
        };
        private_with_links(
            &current,
            owner,
            self.dir,
            if self.path == "output.stage" { 2 } else { 1 },
        )?;
        if identity(&current)? != self.id {
            return Err(invalid());
        }
        at::remove(&parent, name.as_ref(), self.dir)
    }
}
fn collect_tree(
    layout: &Layout,
    parent: &File,
    prefix: &str,
    owner: u32,
    removals: &mut Vec<Removal>,
) -> io::Result<()> {
    for entry in at::names(parent, FILES + DIRS)? {
        let name = entry.to_str().ok_or_else(invalid)?;
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let is_dir = layout.dirs.contains_key(&path);
        let object = if is_dir {
            at::directory(parent, &entry)?
        } else if layout.files.contains(&path) {
            at::regular(parent, &entry)?
        } else {
            return Err(invalid());
        };
        private(&object, owner, is_dir)?;
        if layout.receipts.get(&path) != Some(&identity(&object)?) {
            return Err(invalid());
        }
        if is_dir {
            collect_tree(layout, &object, &path, owner, removals)?;
        }
        removals.push(Removal::new(format!("{ROOT}/{path}"), &object, is_dir)?);
    }
    Ok(())
}
pub(super) fn clean_contents(stage: &File, name: &str) -> io::Result<()> {
    let owner = stage.metadata()?.uid();
    private(stage, owner, true)?;
    let names = at::names(stage, 4)?;
    let tree = name.starts_with(PREFIX);
    let layout = if tree {
        read_layout(stage, name, owner, names.iter().any(|n| n == ROOT))?
    } else {
        Layout::default()
    };

    let mut removals = Vec::new();
    for item in names {
        let local = item.to_str().ok_or_else(invalid)?;
        match local {
            ROOT if tree => {
                let root = at::directory(stage, &item)?;
                private(&root, owner, true)?;
                if layout.receipts.get("@") != Some(&identity(&root)?) {
                    return Err(invalid());
                }
                collect_tree(&layout, &root, "", owner, &mut removals)?;
                removals.push(Removal::new(local.to_owned(), &root, true)?);
            }
            "spools" => {
                let spools = at::directory(stage, &item)?;
                private(&spools, owner, true)?;
                let allowed = [
                    SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
                    SpoolPurpose::ValidatedQvrpBeforeStage12Release,
                ]
                .map(|purpose| format!("{}-0.spool", purpose.as_str()));
                for entry in at::names(&spools, 2)? {
                    let leaf = entry.to_str().ok_or_else(invalid)?;
                    if !allowed.iter().any(|s| s == leaf) {
                        return Err(invalid());
                    }
                    let file = at::regular(&spools, &entry)?;
                    private(&file, owner, false)?;
                    removals.push(Removal::new(format!("spools/{leaf}"), &file, false)?);
                }
                removals.push(Removal::new(local.to_owned(), &spools, true)?);
            }
            "pending" if tree => {
                let (file, dir) = match at::directory(stage, &item) {
                    Ok(folder) => {
                        if !at::names(&folder, 0)?.is_empty() {
                            return Err(invalid());
                        }
                        (folder, true)
                    }
                    Err(_) => {
                        let f = at::regular(stage, &item)?;
                        if f.metadata()?.len() != 0 {
                            return Err(invalid());
                        }
                        (f, false)
                    }
                };
                private(&file, owner, dir)?;
                removals.push(Removal::new(local.to_owned(), &file, dir)?);
            }
            "output.stage" if !tree => {
                let file = at::regular(stage, &item)?;
                private_with_links(&file, owner, false, 2)?;
                removals.push(Removal::new(local.to_owned(), &file, false)?);
            }
            PLAN if tree => {
                let f = at::regular(stage, &item)?;
                private(&f, owner, false)?;
            }
            _ => return Err(invalid()),
        }
    }
    // Remove the plan last so interrupted cleanup can be repeated.
    match at::regular(stage, PLAN.as_ref()) {
        Ok(plan) => removals.push(Removal::new(PLAN.to_owned(), &plan, false)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let dirs = removals
        .iter()
        .filter(|e| e.dir)
        .map(|e| (e.path.clone(), e.id))
        .collect();
    for item in removals {
        item.unlink(stage, owner, &dirs)?;
    }
    stage.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::{symlink, DirBuilderExt};

    #[test]
    fn portable_component_and_collision_properties() {
        for bad in [
            "../x", "x/../y", "/x", "x//y", "x/.", "x/", "é", "e\u{301}", "CON", "x\\y", "a\0b",
        ] {
            assert!(Layout::default().add(bad).is_err(), "{bad:?}");
        }
        for i in 0..128 {
            let a = format!("Dir{i}/A");
            let mut good = Layout::default();
            good.add(&a).unwrap();
            good.add(&format!("Dir{i}/B")).unwrap();
            for alias in [
                a.clone(),
                format!("dir{i}/B"),
                format!("Dir{i}/a"),
                format!("{a}/nested"),
            ] {
                let mut layout = Layout::default();
                layout.add(&a).unwrap();
                assert!(layout.add(&alias).is_err(), "{alias}");
            }
        }
    }

    #[test]
    fn orphan_preflight_preserves_substituted_linked_or_foreign_files() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let parent = std::env::temp_dir().join(format!(
            "qv-clean-tree-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        DirBuilder::new().mode(0o700).create(&parent).unwrap();
        let stage_name = ".qv-v3-tree-v1-0123456789abcdef0123456789abcdef";
        let stage = parent.join(stage_name);
        DirBuilder::new().mode(0o700).create(&stage).unwrap();
        let held = File::open(&stage).unwrap();
        let mut tree = Tree::create(held.try_clone().unwrap(), stage_name).unwrap();
        let mut h = begin_representation_entry_digest(1).unwrap();
        h.update(b"x").unwrap();
        let digest = h.finalize().unwrap();
        for name in ["a", "dir/b"] {
            let mut entry = tree.entry(name, 1, digest).unwrap();
            entry.write_all(b"x").unwrap();
            entry.sync_all().unwrap();
        }
        let leaf = stage.join("tree/dir/b");
        let original = parent.join("held");
        fs::rename(&leaf, &original).unwrap();
        for mode in ["regular", "symlink", "hardlink"] {
            match mode {
                "regular" => fs::write(&leaf, b"x").unwrap(),
                "symlink" => symlink(&original, &leaf).unwrap(),
                _ => fs::hard_link(&original, &leaf).unwrap(),
            }
            assert!(tree
                .check_and_commit(&File::open(&parent).unwrap(), "result".as_ref())
                .is_err());
            assert!(clean_contents(&held, stage_name).is_err());
            assert!(stage.join("tree/a").is_file());
            assert_eq!(fs::read(&original).unwrap(), b"x");
            fs::remove_file(&leaf).unwrap();
        }
        fs::rename(&original, &leaf).unwrap();
        let alien = stage.join("tree/x");
        fs::write(&alien, b"foreign").unwrap();
        assert!(clean_contents(&held, stage_name).is_err());
        assert!(leaf.is_file());
        fs::remove_file(alien).unwrap();
        drop(tree);
        clean_contents(&held, stage_name).unwrap();
        assert_eq!(fs::read_dir(&stage).unwrap().count(), 0);
        fs::remove_dir(stage).unwrap();
        fs::remove_dir(parent).unwrap();
    }
}
