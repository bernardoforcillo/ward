//! In which files of the scanned directory each component was found.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::models::Component;

/// Most files that are named for one component.
const MAX_FILES: usize = 50;
/// Most bytes of paths that are kept for one document.
const MAX_BYTES: usize = 32 * 1024 * 1024;

/// How the text for formats without a field for each file starts.
pub(crate) const FOUND_COMMENT: &str = "Found in: ";

/// The files a component was found in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Occurrences {
    /// Paths relative to the scanned directory, `/`-separated.
    #[serde(default)]
    pub files: BTreeSet<String>,
    /// Whether there are more files. Not how many: a file can be found on several ways, and counting it
    /// once would need all of them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub more: bool,
}

impl Occurrences {
    /// Sentence for formats without a field for each file.
    pub(crate) fn text(&self) -> String {
        let files: Vec<&str> = self.files.iter().map(String::as_str).collect();
        let more = if self.more { " and more" } else { "" };
        format!("{FOUND_COMMENT}{}{more}", files.join(", "))
    }
}

/// What a component is merged and found by: its PURL, else its reference, else name and version.
pub(crate) fn component_key(component: &Component) -> String {
    let key = component.purl.as_ref().or(component.bom_ref.as_ref());
    key.cloned().unwrap_or_else(|| {
        let version = component.version.as_deref().unwrap_or_default();
        format!("{}@{version}", component.name)
    })
}

/// Collects [`Occurrences`] by [`component_key`], within limits.
#[derive(Default)]
pub(crate) struct Recorder {
    found: HashMap<String, Occurrences>,
    bytes: usize,
}

impl Recorder {
    /// Record that `file` lists `components`. Call it once for each file.
    pub(crate) fn add<'a>(
        &mut self,
        components: impl IntoIterator<Item = &'a Component>,
        file: &str,
    ) {
        let file = file
            .replace('\\', "/")
            .replace(char::is_control, "\u{FFFD}");
        let keys: HashSet<String> = components.into_iter().map(component_key).collect();
        for key in keys {
            self.insert(key, file.clone());
        }
    }

    /// Add what another document knows about the component `key`, with each path passed to `rename`.
    pub(crate) fn merge(
        &mut self,
        key: &str,
        other: &Occurrences,
        rename: impl Fn(&str) -> String,
    ) {
        for file in &other.files {
            self.insert(key.to_string(), rename(file));
        }
        if other.more {
            self.found.entry(key.to_string()).or_default().more = true;
        }
    }

    fn insert(&mut self, key: String, file: String) {
        let known = self.found.entry(key).or_default();
        if known.files.contains(&file) {
            return;
        }
        if known.files.len() < MAX_FILES {
            if self.bytes + file.len() <= MAX_BYTES {
                self.bytes += file.len();
                known.files.insert(file);
            } else {
                known.more = true;
            }
            return;
        }
        // Keep the first ones, so that the result does not depend on the order of the directory.
        known.more = true;
        if known.files.last().is_some_and(|last| file < *last)
            && let Some(last) = known.files.pop_last()
        {
            self.bytes = self.bytes - last.len() + file.len();
            known.files.insert(file);
        }
    }

    /// The occurrences of `components`. Entries that were merged into another component are dropped.
    pub(crate) fn finish(mut self, components: &[Component]) -> BTreeMap<String, Occurrences> {
        components
            .iter()
            .filter_map(|c| self.found.remove_entry(&component_key(c)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn component(name: &str) -> Component {
        serde_json::from_value(serde_json::json!({
            "name": name, "version": "1", "purl": format!("pkg:npm/{name}@1"),
        }))
        .expect("component")
    }

    #[test]
    fn files_are_bounded_whatever_order_they_come_in() {
        let all = [component("a"), component("a")];
        let run = |order: &mut dyn Iterator<Item = usize>| {
            let mut recorder = Recorder::default();
            for n in order {
                recorder.add(&all, &format!("p{n:03}/package-lock.json"));
            }
            recorder.add(&[component("stub")], "x");
            recorder.finish(&all)
        };
        let found = run(&mut (0..MAX_FILES + 7));
        assert_eq!(found, run(&mut (0..MAX_FILES + 7).rev()));
        assert_eq!(found.len(), 1);
        let a = &found["pkg:npm/a@1"];
        assert_eq!((a.files.len(), a.more), (MAX_FILES, true));
        assert!(a.files.contains("p000/package-lock.json"));
        assert!(a.text().ends_with(" and more"));
    }

    #[test]
    fn a_file_that_several_others_include_does_not_change_the_result() {
        let run = |order: &mut dyn Iterator<Item = usize>, count: usize| {
            let mut recorder = Recorder::default();
            for n in order {
                recorder.add(&[component("a")], &format!("s{n:03}/requirements.txt"));
                recorder.add(&[component("a")], "zz/base.txt");
            }
            let found = recorder.finish(&[component("a")]);
            // A project of a workspace, with its paths from the root.
            let mut merged = Recorder::default();
            for (key, own) in &found {
                merged.merge(key, own, ToString::to_string);
            }
            assert_eq!(merged.finish(&[component("a")]), found, "{count}");
            found["pkg:npm/a@1"].clone()
        };
        for (count, more) in [(MAX_FILES - 1, false), (MAX_FILES, true), (60, true)] {
            let found = run(&mut (0..count), count);
            assert_eq!(found, run(&mut (0..count).rev(), count));
            assert_eq!(
                (found.files.len(), found.more),
                (MAX_FILES, more),
                "{count}"
            );
        }
    }

    #[test]
    fn long_paths_cannot_fill_the_memory() {
        let mut recorder = Recorder::default();
        let long = "x".repeat(MAX_BYTES / 4);
        for n in 0..10 {
            recorder.add(&[component("a")], &format!("{n}{long}"));
        }
        assert!(recorder.bytes <= MAX_BYTES);
        let found = recorder.finish(&[component("a")]);
        assert_eq!(found["pkg:npm/a@1"].files.len(), 3);
        assert!(found["pkg:npm/a@1"].more);
    }
}
