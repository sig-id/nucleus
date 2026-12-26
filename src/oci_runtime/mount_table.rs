//! The mounts of a container as the kernel reports them. Hardening goes by this
//! rather than by the configuration, which names paths that symlinks redirect
//! and says nothing about the mounts below a recursive bind.

use crate::error::{NucleusError, Result};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

#[derive(Debug)]
pub struct Entry {
    pub id: u64,
    parent: u64,
    /// Relative to the root of the process the table was read from.
    pub path: PathBuf,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug, Default)]
pub struct MountTable(Vec<Entry>);

/// Spaces and the like are octal escapes in mountinfo.
fn unescape(path: &str) -> PathBuf {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let code = (bytes[at] == b'\\')
            .then(|| path.get(at + 1..at + 4))
            .flatten()
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        out.push(code.unwrap_or(bytes[at]));
        at += if code.is_some() { 4 } else { 1 };
    }
    std::ffi::OsString::from_vec(out).into()
}

impl MountTable {
    pub fn parse(mountinfo: &[u8]) -> Result<Self> {
        let entry = |line: &str| {
            let fields: Vec<&str> = line.split(' ').collect();
            let options = || fields.get(5).into_iter().flat_map(|o| o.split(','));
            Some(Entry {
                id: fields.first()?.parse().ok()?,
                parent: fields.get(1)?.parse().ok()?,
                path: unescape(fields.get(4)?),
                writable: options().any(|o| o == "rw"),
                executable: !options().any(|o| o == "noexec"),
            })
        };
        // Only the filesystem's own options can hold other bytes.
        let text = String::from_utf8_lossy(mountinfo);
        let entries: Option<Vec<Entry>> = text.lines().map(entry).collect();
        match entries {
            Some(entries) if !entries.is_empty() => Ok(Self(entries)),
            _ => Err(NucleusError::FilesystemError("unreadable mountinfo".into())),
        }
    }

    fn get(&self, id: u64) -> Option<&Entry> {
        self.0.iter().find(|e| e.id == id)
    }

    /// `entry` and the mounts it is mounted on, up to the root.
    pub fn ancestry<'a>(&'a self, entry: &'a Entry) -> impl Iterator<Item = &'a Entry> {
        std::iter::successors(Some(entry), |e| {
            self.get(e.parent).filter(|parent| parent.id != e.id)
        })
        // Bounded, whatever the kernel reports.
        .take(self.0.len())
    }

    /// Mounts a path can lead to: neither covered nor below something covered.
    pub fn visible(&self) -> impl Iterator<Item = &Entry> {
        let children = |id| self.0.iter().filter(move |e| e.parent == id && e.id != id);
        self.0.iter().filter(move |entry| {
            let covered = children(entry.id).any(|child| child.path == entry.path);
            let beneath = self.ancestry(entry).any(|e| {
                let mut siblings = children(e.parent).filter(|s| s.id != e.id);
                self.get(e.parent).is_some()
                    && siblings.any(|s| s.path != e.path && e.path.starts_with(&s.path))
            });
            !covered && !beneath
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn only_reachable_mounts_are_visible() {
        let table = MountTable::parse(
            br"10 1 0:1 / / rw,relatime - overlay o rw
11 10 0:2 / /a rw,noexec - tmpfs t rw
12 11 0:3 / /a ro - tmpfs t rw
13 11 0:4 / /a/below rw - tmpfs t rw
14 12 0:5 / /a/over rw shared:3 - tmpfs t rw
15 10 0:6 / /b/deep rw - tmpfs t rw
16 10 0:7 / /b rw - tmpfs t rw
17 15 0:7 / /b/deep/er rw - tmpfs t rw
18 16 0:7 / /b/with\040space rw - tmpfs t rw
",
        )
        .unwrap();
        let visible: Vec<_> = table.visible().map(|e| e.id).collect();
        // 13 is below the covered /a, 15 and 17 are below the later /b.
        assert_eq!(visible, [10, 12, 14, 16, 18]);
        let last = table.get(18).unwrap();
        assert_eq!(last.path, Path::new("/b/with space"));
        let up: Vec<_> = table.ancestry(last).map(|e| e.id).collect();
        assert_eq!(up, [18, 16, 10]);
        let flags = |id| {
            let e = table.get(id).unwrap();
            (e.writable, e.executable)
        };
        assert_eq!((flags(11), flags(12)), ((true, false), (false, true)));
        assert!(MountTable::parse(b"").is_err());
        assert!(MountTable::parse(b"nonsense\n").is_err());
    }
}
