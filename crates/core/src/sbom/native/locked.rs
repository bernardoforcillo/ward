//! Which entries of a lockfile in an image are installed there.
//!
//! A lockfile also lists development packages and builds for other platforms. An entry is only left
//! out when it is certain that the lockfile was installed next to it, Ward understands how, and no
//! copy of the entry is found in the whole image. Otherwise it stays, marked with
//! [`INSTALLED_PROP`]: it can still be part of a bundle, or be where Ward does not look.

use std::collections::HashSet;
use std::ops::Range;

use crate::models::Component;

/// Property of a package that a lockfile in an image lists, but that was not found installed.
pub(crate) const INSTALLED_PROP: &str = "ward:installed";
const NOT_FOUND: &str = "not found, only listed in a lockfile";

/// The components one lockfile listed.
pub(crate) struct Lockfile<'a> {
    pub(crate) path: &'a str,
    /// Where they are in the list of all components.
    pub(crate) components: Range<usize>,
    /// PURLs of the packages that a package manager installed next to it, as its own record there
    /// proves. `None` without such a record, or when some of the packages are not known.
    pub(crate) installed: Option<HashSet<String>>,
    /// Names of folders below it with a package that the lockfile does not have. Nobody checks what a
    /// package states about itself, so the entry of that name can be the one installed there.
    pub(crate) contradicted: HashSet<String>,
}

/// The packages found anywhere in the image.
#[derive(Default)]
pub(crate) struct Installed {
    /// PURLs, also of copies inside other packages and of folders no package manager uses.
    pub(crate) purls: HashSet<String>,
    /// Names of folders of packages that do not say what they are, or that are elsewhere.
    pub(crate) unidentified: HashSet<String>,
}

impl Installed {
    /// Whether `component` is certain not to be installed. One that is no registry release may be
    /// installed under another version than the lockfile has.
    fn lacks(&self, component: &Component) -> bool {
        let purl = component.purl.as_ref();
        purl.is_some_and(|purl| !self.purls.contains(purl))
            && !self.unidentified.contains(&component.name)
    }
}

/// What was done about entries that are not installed, as `<lockfile> (<number>)`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Report {
    /// Lockfiles with entries that were left out.
    pub(crate) left_out: Vec<String>,
    /// Lockfiles with entries that were marked.
    pub(crate) marked: Vec<String>,
}

/// Leave out or mark the entries of `lockfiles`, which are in order, that are not `installed`.
pub(crate) fn reconcile(
    components: &mut Vec<Component>,
    lockfiles: &[Lockfile<'_>],
    installed: &Installed,
) -> Report {
    let mut report = Report::default();
    let mut left_out: HashSet<usize> = HashSet::new();
    for lockfile in lockfiles {
        // Packages next to a lockfile of which it has none came from elsewhere.
        let is_installed = lockfile.installed.as_ref().is_some_and(|own| {
            let mut purls = components[lockfile.components.clone()].iter();
            purls.any(|c| c.purl.as_ref().is_some_and(|purl| own.contains(purl)))
        });
        let mut missing: HashSet<String> = HashSet::new();
        for at in lockfile.components.clone() {
            let component = &mut components[at];
            if !installed.lacks(component) || lockfile.contradicted.contains(&component.name) {
                continue;
            }
            missing.extend(component.purl.clone());
            if is_installed {
                left_out.insert(at);
            } else {
                let property = INSTALLED_PROP.to_string();
                component.properties.insert(property, NOT_FOUND.to_string());
            }
        }
        if !missing.is_empty() {
            let list = match is_installed {
                true => &mut report.left_out,
                false => &mut report.marked,
            };
            list.push(format!("{} ({})", lockfile.path, missing.len()));
        }
    }
    if left_out.is_empty() {
        return report;
    }
    let mut gone: HashSet<String> = HashSet::new();
    let mut at = 0;
    components.retain(|component| {
        let stays = !left_out.contains(&at);
        if !stays {
            gone.extend(component.purl.clone());
        }
        at += 1;
        stays
    });
    // Another lockfile, without its packages next to it, may list the same one.
    for purl in components.iter().filter_map(|c| c.purl.as_ref()) {
        gone.remove(purl);
    }
    for component in components {
        component.dependencies.retain(|id| !gone.contains(id));
    }
    report
}
