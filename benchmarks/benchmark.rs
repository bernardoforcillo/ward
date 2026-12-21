//! Measure CycloneDX inventory and vulnerability scanning pipelines.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    ffi::{OsStr, OsString},
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

use clap::{Parser, ValueEnum};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Clone, Copy, ValueEnum)]
enum Pipeline {
    Ward,
    Trivy,
    SyftGrype,
}

impl Pipeline {
    fn name(self) -> &'static str {
        match self {
            Self::Ward => "ward",
            Self::Trivy => "trivy",
            Self::SyftGrype => "syft-grype",
        }
    }

    fn commands(self, target: &Path, sbom: &Path, report: &Path) -> Vec<Command> {
        fn prefixed(prefix: &str, path: &Path) -> OsString {
            let mut value = OsString::from(prefix);
            value.push(path);
            value
        }

        match self {
            Self::Ward => {
                let mut ward = Command::new("ward");
                ward.arg("scan")
                    .arg(target)
                    .args(["--fail-on", "none", "--quiet"])
                    .arg("--output")
                    .arg(prefixed("cyclonedx=", sbom))
                    .arg("--output")
                    .arg(prefixed("json=", report));
                vec![ward]
            }
            Self::Trivy => {
                let mut trivy = Command::new("trivy");
                trivy
                    .args([
                        "fs",
                        "--include-dev-deps",
                        "--scanners",
                        "vuln",
                        "--format",
                        "cyclonedx",
                        "--output",
                    ])
                    .arg(sbom)
                    .arg(target);
                vec![trivy]
            }
            Self::SyftGrype => {
                let mut syft = Command::new("syft");
                syft.arg(prefixed("dir:", target))
                    .arg("-o")
                    .arg(prefixed("cyclonedx-json=", sbom));
                let mut grype = Command::new("grype");
                grype
                    .arg(prefixed("sbom:", sbom))
                    .args(["-o", "json", "--file"])
                    .arg(report);
                vec![syft, grype]
            }
        }
    }
}

#[derive(Parser)]
#[command(about = "Time CycloneDX SBOM and vulnerability scans on a local directory")]
struct Args {
    directory: PathBuf,
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..))]
    runs: u32,
    #[arg(long, value_enum, num_args = 1.., default_values = ["ward", "trivy", "syft-grype"])]
    tools: Vec<Pipeline>,
}

fn read_json(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn check(tool: &OsStr, status: std::process::ExitStatus) -> Result<()> {
    if !status.success() {
        return Err(format!("{} exited with {status}", tool.to_string_lossy()).into());
    }
    Ok(())
}

fn findings(result: &Value) -> Result<usize> {
    if let Some(projects) = result["projects"].as_array() {
        return projects
            .iter()
            .map(|project| findings(&project["result"]))
            .sum();
    }

    result["matches"]
        .as_array()
        .map(Vec::len)
        .ok_or_else(|| "missing matches array".into())
}

fn measure(pipeline: Pipeline, target: &Path, runs: u32) -> Result<Value> {
    let temp = tempfile::tempdir()?;
    let sbom = temp.path().join("inventory.json");
    let report = temp.path().join("vulnerabilities.json");
    let mut commands = pipeline.commands(target, &sbom, &report);
    let mut versions = BTreeMap::new();
    for command in &commands {
        let tool = command.get_program();
        let version = Command::new(tool)
            .arg("--version")
            .stderr(Stdio::inherit())
            .output()
            .map_err(|error| format!("could not run {}: {error}", tool.to_string_lossy()))?;
        check(tool, version.status)?;
        versions.insert(
            tool.to_string_lossy().into_owned(),
            String::from_utf8_lossy(&version.stdout).trim().to_owned(),
        );
    }

    let mut timings = Vec::new();
    let mut inventory = Value::Null;
    let mut count = 0;
    for _ in 0..=runs {
        for path in [&sbom, &report] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }

        let start = Instant::now();
        for command in &mut commands {
            let status = command.stdout(Stdio::null()).status()?;
            check(command.get_program(), status)?;
        }
        let seconds = start.elapsed().as_secs_f64();
        timings.push((seconds * 10_000.0).round() / 10_000.0);

        inventory = read_json(&sbom)?;
        if inventory["bomFormat"] != "CycloneDX" {
            return Err(format!(
                "{} produced an invalid CycloneDX inventory",
                pipeline.name()
            )
            .into());
        }
        count = match pipeline {
            Pipeline::Trivy => inventory["vulnerabilities"].as_array().map_or(0, Vec::len),
            _ => findings(&read_json(&report)?)?,
        };
    }

    let components = inventory["components"].as_array();
    let purls: BTreeSet<_> = components
        .into_iter()
        .flatten()
        .filter_map(|component| component["purl"].as_str().filter(|purl| !purl.is_empty()))
        .map(|purl| percent_encoding::percent_decode_str(purl).decode_utf8_lossy())
        .collect();
    let joined = purls
        .iter()
        .map(|purl| purl.as_ref())
        .collect::<Vec<_>>()
        .join("\n");
    let mut warm = timings[1..].to_vec();
    warm.sort_by(f64::total_cmp);
    let median = (warm[(warm.len() - 1) / 2] + warm[warm.len() / 2]) / 2.0;

    Ok(json!({
        "versions": versions,
        "findings": count,
        "first_seconds": timings[0],
        "repeat_seconds": timings[1..],
        "median_seconds": median,
        "unique_purls": purls.len(),
        "purl_sha256": Sha256::digest(joined.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
    }))
}

fn main() -> Result<()> {
    let args = Args::parse();
    let target = args.directory.canonicalize()?;
    if !target.is_dir() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "expected a directory").into());
    }

    let mut results = BTreeMap::new();
    for pipeline in args.tools {
        results.insert(pipeline.name(), measure(pipeline, &target, args.runs)?);
    }

    let timestamp = jiff::Timestamp::now()
        .strftime("%Y-%m-%dT%H%M%S%.9fZ")
        .to_string();
    let report_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("reports")
        .join(timestamp);
    fs::create_dir_all(report_dir.parent().expect("report directory has a parent"))?;
    fs::create_dir(&report_dir)?;
    let payload = serde_json::to_string_pretty(&json!({
        "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        "results": results,
    }))?;
    fs::write(report_dir.join("results.json"), format!("{payload}\n"))?;
    println!("{payload}");
    Ok(())
}
