//! Parser conformance (golden files) and robustness (deterministic fuzzing) tests.
//!
//! Golden cases live in `tests/golden/<case>/<lockfile>` with an `expected.json` next to them.
//! Regenerate expectations after an intentional parser change with
//! `WARD_UPDATE_GOLDEN=1 cargo test -p ward-core --test parsers`, then review the diff:
//! golden files pin current behavior, they are not an independent oracle.

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;
use ward_core::models::Component;
use ward_core::sbom::NativeSbomScanner;
use ward_core::sbom::native::binaries::inspect_binary_bytes;
use ward_core::sbom::native::os_packages::{parse_apk_installed, parse_dpkg_status};

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn case_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(golden_dir())
        .expect("golden dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs
}

fn lockfile_in(dir: &Path) -> PathBuf {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .expect("case dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.file_name().is_some_and(|n| n != "expected.json"))
        .collect();
    assert_eq!(
        files.len(),
        1,
        "{}: expected exactly one lockfile",
        dir.display()
    );
    files.remove(0)
}

fn normalize(mut components: Vec<Component>) -> String {
    components.sort_by(|a, b| (&a.purl, &a.name, &a.version).cmp(&(&b.purl, &b.name, &b.version)));
    for c in &mut components {
        c.dependencies.sort();
    }
    let value: Value = serde_json::to_value(&components).expect("serialize");
    let mut text = serde_json::to_string_pretty(&value).expect("pretty");
    text.push('\n');
    text
}

#[test]
fn golden_lockfiles_match_expected_components() {
    let scanner = NativeSbomScanner::with_default_parsers();
    let update = std::env::var_os("WARD_UPDATE_GOLDEN").is_some();
    let mut failures = Vec::new();

    for dir in case_dirs() {
        let lockfile = lockfile_in(&dir);
        let matching: Vec<_> = scanner
            .parsers()
            .iter()
            .filter(|p| p.matches(&lockfile))
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "{}: exactly one parser must claim this file",
            lockfile.display()
        );
        let content = fs::read_to_string(&lockfile).expect("read lockfile");
        let actual = normalize(matching[0].parse(&content));
        assert!(
            actual.contains("\"name\""),
            "{}: parser produced no components",
            dir.display()
        );

        let expected_path = dir.join("expected.json");
        if update {
            fs::write(&expected_path, &actual).expect("write golden");
            continue;
        }
        match fs::read_to_string(&expected_path) {
            Ok(expected) if expected == actual => {}
            Ok(_) => failures.push(format!("{} differs from expected.json", dir.display())),
            Err(_) => failures.push(format!("{} has no expected.json", dir.display())),
        }
    }
    assert!(
        failures.is_empty(),
        "golden mismatches:\n{}",
        failures.join("\n")
    );
}

/// Small deterministic xorshift PRNG so fuzz failures are reproducible.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut data = seed.to_vec();
    match rng.below(5) {
        0 => data.truncate(rng.below(data.len() + 1)),
        1 => {
            for _ in 0..=rng.below(16) {
                if !data.is_empty() {
                    let i = rng.below(data.len());
                    data[i] = rng.next() as u8;
                }
            }
        }
        2 if !data.is_empty() => {
            let start = rng.below(data.len());
            let end = (start + rng.below(512)).min(data.len());
            let chunk = data[start..end].to_vec();
            let at = rng.below(data.len());
            data.splice(at..at, chunk);
        }
        3 if !data.is_empty() => {
            let start = rng.below(data.len());
            let end = (start + rng.below(512)).min(data.len());
            data.drain(start..end);
        }
        _ => {
            for _ in 0..=rng.below(8) {
                let at = rng.below(data.len() + 1);
                data.insert(at, [0u8, b'"', b'\\', b'{', b'[', 0xFF][rng.below(6)]);
            }
        }
    }
    data
}

fn pathological_inputs() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", Vec::new()),
        ("one-megabyte-single-line", vec![b'a'; 1 << 20]),
        ("one-megabyte-newlines", vec![b'\n'; 1 << 20]),
        ("deep-arrays", "[".repeat(200_000).into_bytes()),
        ("deep-objects", "{\"a\":".repeat(100_000).into_bytes()),
        ("unterminated-quotes", "\"".repeat(200_000).into_bytes()),
        ("nul-bytes", vec![0u8; 100_000]),
        (
            "many-keys",
            (0..20_000)
                .map(|i| format!("k{i}: v{i}\n"))
                .collect::<String>()
                .into_bytes(),
        ),
        (
            "indent-ladder",
            (0..3_000)
                .map(|i| format!("{}x:\n", " ".repeat(i)))
                .collect::<String>()
                .into_bytes(),
        ),
    ]
}

const TIME_BUDGET: Duration = Duration::from_secs(10);

#[test]
fn parsers_never_panic_or_stall_on_hostile_input() {
    let scanner = NativeSbomScanner::with_default_parsers();
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    for dir in case_dirs() {
        let name = dir.file_name().unwrap().to_string_lossy().to_string();
        seeds.push((name, fs::read(lockfile_in(&dir)).expect("seed")));
    }

    let mut inputs: Vec<(String, Vec<u8>)> = pathological_inputs()
        .into_iter()
        .map(|(n, d)| (n.to_string(), d))
        .collect();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for (name, seed) in &seeds {
        // Keep the large real-world lockfile cheaper so the suite stays fast in debug builds.
        let rounds = if seed.len() > 50_000 { 12 } else { 60 };
        for round in 0..rounds {
            inputs.push((format!("{name}#{round}"), mutate(&mut rng, seed)));
        }
    }
    let mut garbage = Rng(42);
    for round in 0..40 {
        let len = garbage.below(4096);
        let data = (0..len).map(|_| garbage.next() as u8).collect();
        inputs.push((format!("random#{round}"), data));
    }

    assert!(
        inputs.len() > 700,
        "fuzz corpus unexpectedly small: {}",
        inputs.len()
    );

    let mut problems = Vec::new();
    for (label, data) in &inputs {
        let text = String::from_utf8_lossy(data).into_owned();
        for parser in scanner.parsers() {
            let started = Instant::now();
            let outcome = catch_unwind(AssertUnwindSafe(|| parser.parse(&text)));
            let elapsed = started.elapsed();
            if outcome.is_err() {
                problems.push(format!("PANIC {} on {label}", parser.ecosystem()));
            } else if elapsed > TIME_BUDGET {
                problems.push(format!(
                    "SLOW {} on {label}: {elapsed:?}",
                    parser.ecosystem()
                ));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "{} problem(s):\n{}",
        problems.len(),
        problems.join("\n")
    );
}

#[test]
fn binary_and_os_package_extractors_survive_hostile_input() {
    let mut rng = Rng(7);
    let dpkg =
        "Package: libc6\nVersion: 2.36-9\nArchitecture: amd64\nDepends: libgcc-s1, foo (>= 1)\n\n";
    let apk = "P:musl\nV:1.2.4-r2\nA:x86_64\nD:so:libc.musl\n\n";
    let go = b"\xff Go buildinf:\x08\x02dep\texample.com/x\tv1.0.0\th1:abc\n";
    let auditable = br#"{"packages":[{"name":"serde","version":"1.0.0","source":"crates.io"}]}"#;

    let mut problems = Vec::new();
    for round in 0..300 {
        let go_input = mutate(&mut rng, go);
        let au_input = mutate(&mut rng, auditable);
        let mut elf = b"\x7fELF".to_vec();
        elf.extend(mutate(&mut rng, go));
        elf.extend(mutate(&mut rng, auditable));
        let dpkg_input = String::from_utf8_lossy(&mutate(&mut rng, dpkg.as_bytes())).into_owned();
        let apk_input = String::from_utf8_lossy(&mutate(&mut rng, apk.as_bytes())).into_owned();

        let started = Instant::now();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            inspect_binary_bytes(&go_input);
            inspect_binary_bytes(&au_input);
            inspect_binary_bytes(&elf);
            parse_dpkg_status(&dpkg_input, "debian");
            parse_apk_installed(&apk_input, "alpine");
        }));
        if outcome.is_err() {
            problems.push(format!("PANIC in round {round}"));
        } else if started.elapsed() > TIME_BUDGET {
            problems.push(format!("SLOW round {round}"));
        }
    }
    for (label, data) in pathological_inputs() {
        let started = Instant::now();
        let outcome = catch_unwind(AssertUnwindSafe(|| inspect_binary_bytes(&data)));
        if outcome.is_err() {
            problems.push(format!("PANIC binary extractor on {label}"));
        } else if started.elapsed() > TIME_BUDGET {
            problems.push(format!(
                "SLOW binary extractor on {label}: {:?}",
                started.elapsed()
            ));
        }
    }
    assert!(problems.is_empty(), "problem(s):\n{}", problems.join("\n"));
}

fn parse_with(file_name: &str, content: &str) -> Vec<Component> {
    let scanner = NativeSbomScanner::with_default_parsers();
    let path = Path::new(file_name);
    let parser = scanner
        .parsers()
        .iter()
        .find(|p| p.matches(path))
        .expect("parser for file");
    parser.parse(content)
}

#[test]
fn go_mod_replace_directives_change_the_resolved_module() {
    let content = "module m\n\nrequire (\n\texample.com/a v1.0.0\n\texample.com/b v2.0.0\n\texample.com/c v3.0.0\n)\n\n\
replace example.com/a => example.com/fork-a v1.1.0\n\
replace (\n\texample.com/b v2.0.0 => ../local-b\n\texample.com/c => example.com/other-c v3.1.0\n)\n";
    let comps = parse_with("go.mod", content);
    let by_name = |n: &str| comps.iter().find(|c| c.name == n).expect(n);

    let a = by_name("example.com/fork-a");
    assert_eq!(a.version.as_deref(), Some("v1.1.0"));
    assert_eq!(
        a.purl.as_deref(),
        Some("pkg:golang/example.com/fork-a@v1.1.0")
    );
    assert_eq!(
        a.properties.get("go:replaced-from").map(String::as_str),
        Some("example.com/a@v1.0.0")
    );

    // A local-path replacement is not the published module: no purl, explicit reason.
    let b = by_name("example.com/b");
    assert!(b.purl.is_none());
    assert!(b.skipped_reason.as_deref().unwrap().contains("local path"));

    assert_eq!(
        by_name("example.com/other-c").version.as_deref(),
        Some("v3.1.0")
    );
}

#[test]
fn maven_properties_resolve_and_unresolvable_versions_stay_visible() {
    let pom = "<project><groupId>g</groupId><artifactId>app</artifactId><version>5.0</version>\
<properties><lib.version>1.2.3</lib.version></properties><dependencies>\
<dependency><groupId>x</groupId><artifactId>direct</artifactId><version>${lib.version}</version></dependency>\
<dependency><groupId>x</groupId><artifactId>self</artifactId><version>${project.version}</version></dependency>\
<dependency><groupId>x</groupId><artifactId>missing-prop</artifactId><version>${nope}</version></dependency>\
<dependency><groupId>x</groupId><artifactId>managed</artifactId></dependency>\
</dependencies></project>";
    let comps = parse_with("pom.xml", pom);
    let by_name = |n: &str| comps.iter().find(|c| c.name == n).expect(n);

    assert_eq!(by_name("x:direct").version.as_deref(), Some("1.2.3"));
    assert_eq!(by_name("x:self").version.as_deref(), Some("5.0"));

    // Never silently dropped: kept without a purl and with the reason recorded.
    for name in ["x:missing-prop", "x:managed"] {
        let c = by_name(name);
        assert!(c.purl.is_none() && c.version.is_none(), "{name}");
        assert!(c.skipped_reason.is_some(), "{name}");
    }
    assert!(
        by_name("x:missing-prop")
            .skipped_reason
            .as_deref()
            .unwrap()
            .contains("nope")
    );
}

mod binaries {
    use ward_core::models::Component;
    use ward_core::sbom::native::binaries::{inspect_binary_bytes, inspect_binary_reader};

    const MAGIC: &[u8] = b"\xff Go buildinf:";
    const START: [u8; 16] = [
        0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18,
        0xe6,
    ];
    const END: [u8; 16] = [
        0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8,
        0xf2,
    ];

    fn varint(out: &mut Vec<u8>, mut n: usize) {
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }

    /// A Go 1.18+ style inline `BuildInfo` block, as written by the linker.
    fn go_buildinfo(version: &str, modinfo: &str) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend([8, 2]);
        out.resize(32, 0);
        varint(&mut out, version.len());
        out.extend(version.as_bytes());
        let mut info = START.to_vec();
        info.extend(modinfo.as_bytes());
        info.extend(END);
        varint(&mut out, info.len());
        out.extend(info);
        out
    }

    fn binary_with(padding_before: usize, buildinfo: &[u8]) -> Vec<u8> {
        let mut bin = b"\x7fELF".to_vec();
        bin.resize(padding_before, 0xAB);
        bin.extend(buildinfo);
        bin
    }

    fn find<'a>(comps: &'a [Component], name: &str) -> &'a Component {
        comps
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("missing {name}"))
    }

    const MODINFO: &str = "path\texample.com/app\nmod\texample.com/app\t(devel)\t\n\
dep\texample.com/plain\tv1.2.3\th1:aaa=\n\
dep\texample.com/forked\tv1.0.0\th1:bbb=\n=>\texample.com/fork\tv1.0.1\th1:ccc=\n\
dep\texample.com/local\tv0.1.0\th1:ddd=\n=>\t../local\n\
dep\texample.com/staging\t(devel)\t\nbuild\t-compiler=gc\n";

    #[test]
    fn go_buildinfo_yields_modules_replacements_and_stdlib() {
        let bin = binary_with(1024, &go_buildinfo("go1.22.3", MODINFO));
        let comps = inspect_binary_bytes(&bin);

        let plain = find(&comps, "example.com/plain");
        assert_eq!(
            plain.purl.as_deref(),
            Some("pkg:golang/example.com/plain@v1.2.3")
        );

        // The replacement is what was compiled in; the original is kept as provenance.
        let forked = find(&comps, "example.com/fork");
        assert_eq!(forked.version.as_deref(), Some("v1.0.1"));
        assert_eq!(
            forked
                .properties
                .get("go:replaced-from")
                .map(String::as_str),
            Some("example.com/forked@v1.0.0")
        );
        assert!(comps.iter().all(|c| c.name != "example.com/forked"));

        let local = find(&comps, "example.com/local");
        assert!(local.purl.is_none());
        assert!(
            local
                .skipped_reason
                .as_deref()
                .unwrap()
                .contains("local path")
        );

        let staging = find(&comps, "example.com/staging");
        assert!(staging.purl.is_none() && staging.version.is_none());
        assert!(
            staging
                .skipped_reason
                .as_deref()
                .unwrap()
                .contains("(devel)")
        );

        // The main module is the program itself. It has no published version here.
        let main = find(&comps, "example.com/app");
        assert!(main.purl.is_none() && main.version.is_none());
        assert_eq!(main.dependencies.len(), 5);

        // OSV tracks the standard library as `pkg:golang/stdlib@<semver>` (no `go` prefix).
        let std = find(&comps, "stdlib");
        assert_eq!(std.purl.as_deref(), Some("pkg:golang/stdlib@1.22.3"));
    }

    #[test]
    fn stdlib_versions_are_normalized_or_skipped() {
        for (go, expected) in [
            ("go1.22", Some("1.22.0")),
            ("go1.21rc2", None),
            ("devel +abc", None),
        ] {
            let comps = inspect_binary_bytes(&binary_with(64, &go_buildinfo(go, MODINFO)));
            let got = comps
                .iter()
                .find(|c| c.name == "stdlib")
                .and_then(|c| c.version.as_deref());
            assert_eq!(got, expected, "{go}");
        }
    }

    #[test]
    fn streaming_matches_full_scan_even_across_chunk_boundaries() {
        let info = go_buildinfo("go1.23.1", MODINFO);
        // Place the magic so it straddles the 4 MiB read boundary of the streaming reader.
        for padding in [4 * 1024 * 1024 - 7, 4 * 1024 * 1024 + 3, 9 * 1024 * 1024] {
            let bin = binary_with(padding, &info);
            let full = inspect_binary_bytes(&bin);
            let streamed = inspect_binary_reader(bin.as_slice()).expect("io");
            let key = |c: &Component| (c.name.clone(), c.version.clone(), c.purl.clone());
            let mut a: Vec<_> = full.iter().map(key).collect();
            let mut b: Vec<_> = streamed.iter().map(key).collect();
            a.sort();
            b.sort();
            assert_eq!(a, b, "padding {padding}");
            assert!(!a.is_empty());
        }
    }

    #[test]
    fn streaming_ignores_non_go_binaries() {
        let plain = vec![0x7f; 6 * 1024 * 1024];
        let found = inspect_binary_reader(plain.as_slice()).expect("io");
        assert!(found.is_empty());
    }

    #[test]
    fn streaming_finds_old_go_and_cargo_auditable_data() {
        let boundary = 4 * 1024 * 1024;
        // Before Go 1.18 the header only pointed to the strings.
        let mut old = MAGIC.to_vec();
        old.extend([8, 0]);
        old.resize(100, 0);
        old.extend(START);
        old.extend(MODINFO.as_bytes());
        old.extend(END);
        let auditable =
            br#"{"packages":[{"name":"serde","version":"1.0.200","source":"crates.io"}]}"#;
        for padding in [64, boundary - 120, boundary - 30, 9 * 1024 * 1024] {
            for (data, name) in [(old.as_slice(), "example.com/plain"), (auditable, "serde")] {
                let mut bin = binary_with(padding, data);
                bin.resize(bin.len() + 5 * 1024 * 1024, 0);
                let found = inspect_binary_reader(bin.as_slice()).expect("io");
                find(&found, name);
            }
        }
    }

    #[test]
    fn a_tool_that_holds_the_go_magic_as_a_constant_is_read() {
        let mut bin = binary_with(64, MAGIC);
        bin.resize(5 * 1024 * 1024, 0);
        bin.extend(go_buildinfo("go1.23.1", MODINFO));
        find(&inspect_binary_bytes(&bin), "example.com/plain");
        let found = inspect_binary_reader(bin.as_slice()).expect("io");
        find(&found, "example.com/plain");
    }

    #[test]
    fn a_main_module_gets_a_purl_only_for_a_release() {
        // Versions and paths from the images of Traefik, CoreDNS and gosu, and Go's own commands.
        let dirty = "v1.4.0+dirty";
        for (module, version, purl) in [
            (
                "github.com/traefik/traefik/v3",
                "v3.8.3",
                Some("pkg:golang/github.com/traefik/traefik/v3@v3.8.3"),
            ),
            (
                "github.com/coredns/coredns",
                "v0.0.0-20261021021732-a6fde3fe339c",
                None,
            ),
            ("github.com/tianon/gosu", "(devel)", None),
            ("github.com/tianon/gosu", dirty, None),
            ("cmd", "v1.0.0", None),
            ("example.com/empty", "", None),
        ] {
            let info = format!("path\tx\nmod\t{module}\t{version}\t\ndep\texample.com/a\tv1.0.0\n");
            let bin = binary_with(64, &go_buildinfo("go1.23.1", &info));
            let comps = inspect_binary_bytes(&bin);
            let main = find(&comps, module);
            assert_eq!(main.component_type, "application");
            assert_eq!(main.purl.as_deref(), purl, "{module} {version}");
            assert_eq!(main.skipped_reason.is_none(), purl.is_some());
            assert_eq!(
                main.dependencies,
                [
                    "pkg:golang/example.com/a@v1.0.0",
                    "pkg:golang/stdlib@1.23.1"
                ]
            );
        }
    }

    #[test]
    fn cargo_auditable_excludes_build_and_root_and_flags_non_registry_sources() {
        let json = r#"{"packages":[
          {"name":"app","version":"1.0.0","source":"local","root":true,"dependencies":[1,2,3]},
          {"name":"serde","version":"1.0.200","source":"crates.io","dependencies":[]},
          {"name":"cc","version":"1.0.90","source":"crates.io","kind":"build"},
          {"name":"forked","version":"0.3.0","source":"git"},
          {"name":"log","version":"0.4.20","source":"crates.io","dependencies":[1]}
        ]}"#;
        let mut bin = b"\x7fELF".to_vec();
        bin.extend(vec![0u8; 64]);
        bin.extend(json.as_bytes());
        let comps = inspect_binary_bytes(&bin);

        let names: Vec<&str> = comps.iter().map(|c| c.name.as_str()).collect();
        assert!(!names.contains(&"app"), "root crate is the product itself");
        assert!(
            !names.contains(&"cc"),
            "build-only crates are not linked in"
        );

        let forked = find(&comps, "forked");
        assert!(
            forked.purl.is_none(),
            "git crates must not be matched against crates.io"
        );
        assert!(forked.skipped_reason.as_deref().unwrap().contains("git"));

        let log = find(&comps, "log");
        assert_eq!(
            log.dependencies,
            vec!["pkg:cargo/serde@1.0.200".to_string()]
        );
    }
}
