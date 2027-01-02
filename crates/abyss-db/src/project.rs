//! Where a project keeps its abyss state: the `.abyss` directory next to the sources.
//!
//! ```text
//! .abyss/
//!   config.json                 toolchain paths (written by `abyss init`)
//!   report.db                   the SQLite report
//!   shims/                      cc, c++, clang ... wrappers put first in PATH by `abyss build`
//!   variants/<spec>/fragments/  compiler plugin output, SARIF, optimization records
//!   variants/<spec>/build/      suggested build directory ({build} in build commands)
//!   variants/<spec>/links.jsonl link steps seen by the wrapper in the last build
//!   sessions/                   sockets and logs of live debug sessions
//!   runs/                       captured output of recorded runs
//! ```

use crate::Db;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    /// clang driver used for every build; its directory must also hold clang++ and
    /// llvm-config.
    pub clang: Option<String>,
    pub riscv_sysroot: Option<String>,
    pub riscv_gcc_toolchain: Option<String>,
    /// User-mode emulator used to run RISC-V programs on this host.
    pub qemu_riscv64: Option<String>,
    pub gdb: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Plain,
    Asan,
    Tsan,
    Lto,
    /// Built to count which lines, functions and branches a run executes.
    Cov,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Plain => "plain",
            Kind::Asan => "asan",
            Kind::Tsan => "tsan",
            Kind::Lto => "lto",
            Kind::Cov => "cov",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    X86_64,
    Riscv64,
}

impl Target {
    pub fn name(self) -> &'static str {
        match self {
            Target::X86_64 => "x86_64",
            Target::Riscv64 => "riscv64",
        }
    }

    /// The architecture of the machine abyss is running on, when it is one abyss can
    /// build for. Programs for this target are built without cross-compilation flags and
    /// run directly; any other target is a cross build and needs an emulator to run.
    pub fn host() -> Option<Target> {
        match std::env::consts::ARCH {
            "x86_64" => Some(Target::X86_64),
            "riscv64" => Some(Target::Riscv64),
            _ => None,
        }
    }

    pub fn is_host(self) -> bool {
        Target::host() == Some(self)
    }
}

/// A build variant as the user names it: `plain`, `asan`, `tsan`, `lto`, `cov`, optionally with
/// a target: `plain@riscv64`. Without a target it is built for the machine abyss runs on,
/// so `plain` is an x86-64 build on an x86-64 machine and a RISC-V build on a RISC-V one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantSpec {
    /// Canonical spelling, used as the variant's name and directory.
    pub name: String,
    pub kind: Kind,
    pub target: Target,
}

impl VariantSpec {
    pub fn parse(spec: &str) -> Result<VariantSpec> {
        Self::parse_on(spec, Target::host())
    }

    /// [`VariantSpec::parse`] for a given host architecture.
    pub fn parse_on(spec: &str, host: Option<Target>) -> Result<VariantSpec> {
        let (kind_text, target_text) = match spec.split_once('@') {
            Some((k, t)) => (k, Some(t)),
            None => (spec, None),
        };
        let kind = match kind_text {
            "plain" | "" => Kind::Plain,
            "asan" => Kind::Asan,
            "tsan" => Kind::Tsan,
            "lto" => Kind::Lto,
            "cov" => Kind::Cov,
            other => bail!("unknown variant kind `{other}` (plain, asan, tsan, lto, cov; add @riscv64 for RISC-V)"),
        };
        let target = match target_text {
            None | Some("host") | Some("native") => match host {
                Some(h) => h,
                None => bail!(
                    "this machine is {}, which abyss cannot build for; name a target: {}@x86_64 or {}@riscv64",
                    std::env::consts::ARCH,
                    kind.name(),
                    kind.name()
                ),
            },
            Some("x86_64") | Some("x86-64") | Some("x86") => Target::X86_64,
            Some("riscv64") | Some("riscv") | Some("rv64") => Target::Riscv64,
            Some(other) => bail!("unknown target `{other}` (x86_64, riscv64)"),
        };
        // The machine's own architecture needs no suffix; every other target carries one.
        let name = if Some(target) == host { kind.name().to_string() } else { format!("{}@{}", kind.name(), target.name()) };
        Ok(VariantSpec { name, kind, target })
    }
}

#[derive(Debug, Clone)]
pub struct Project {
    /// Directory that contains `.abyss`.
    pub root: PathBuf,
    /// The `.abyss` directory itself.
    pub dir: PathBuf,
}

impl Project {
    /// The project for `start` (or the current directory): `$ABYSS_ROOT` if set, else the
    /// nearest ancestor that has a `.abyss` directory.
    pub fn find(start: Option<&Path>) -> Result<Project> {
        if start.is_none() {
            if let Ok(root) = std::env::var("ABYSS_ROOT") {
                if !root.is_empty() {
                    let root = PathBuf::from(root);
                    return Ok(Project { dir: root.join(".abyss"), root });
                }
            }
        }
        let begin = match start {
            Some(p) => p.to_path_buf(),
            None => std::env::current_dir().context("reading the current directory")?,
        };
        let begin = begin.canonicalize().unwrap_or(begin);
        let mut dir = begin.as_path();
        loop {
            if dir.join(".abyss").is_dir() {
                return Ok(Project { root: dir.to_path_buf(), dir: dir.join(".abyss") });
            }
            match dir.parent() {
                Some(parent) => dir = parent,
                None => bail!(
                    "no abyss project here: no .abyss directory in {} or above (run `abyss init` first)",
                    begin.display()
                ),
            }
        }
    }

    /// Like [`Project::find`], but creates `.abyss` in `start` when none exists.
    pub fn find_or_create(start: Option<&Path>) -> Result<Project> {
        if let Ok(p) = Self::find(start) {
            return Ok(p);
        }
        let root = match start {
            Some(p) => p.to_path_buf(),
            None => std::env::current_dir()?,
        };
        let root = root.canonicalize().unwrap_or(root);
        let dir = root.join(".abyss");
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        Ok(Project { root, dir })
    }

    pub fn db_path(&self) -> PathBuf {
        self.dir.join("report.db")
    }

    /// Open the report for writing. A report that was written under another project
    /// root (the project was moved or copied) is rewritten to this one first.
    pub fn open_db(&self) -> Result<Db> {
        let db = Db::open(&self.db_path())?;
        if let Some(from) = crate::relocate::settle(&db, &self.root)? {
            eprintln!("abyss: the report was written in {from}; its paths now point to {}", self.root.display());
        }
        Ok(db)
    }

    /// Read-only handle; fails with a hint when nothing has been built yet.
    pub fn open_db_readonly(&self) -> Result<Db> {
        if !self.db_path().exists() {
            bail!("the report is empty; run `abyss build -- <your build command>` first");
        }
        Db::open_readonly(&self.db_path())
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir.join("config.json")
    }

    pub fn config(&self) -> Config {
        std::fs::read_to_string(self.config_path())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save_config(&self, config: &Config) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        std::fs::write(self.config_path(), serde_json::to_string_pretty(config)? + "\n")
            .with_context(|| format!("writing {}", self.config_path().display()))
    }

    pub fn variant_dir(&self, spec: &str) -> PathBuf {
        self.dir.join("variants").join(spec)
    }

    pub fn fragment_dir(&self, spec: &str) -> PathBuf {
        self.variant_dir(spec).join("fragments")
    }

    pub fn build_dir(&self, spec: &str) -> PathBuf {
        self.variant_dir(spec).join("build")
    }

    pub fn links_path(&self, spec: &str) -> PathBuf {
        self.variant_dir(spec).join("links.jsonl")
    }

    pub fn shims_dir(&self) -> PathBuf {
        self.dir.join("shims")
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.dir.join("sessions")
    }

    pub fn runs_dir(&self) -> PathBuf {
        self.dir.join("runs")
    }

    /// Make a path relative to the project root for display; other paths are unchanged.
    pub fn short<'a>(&self, path: &'a str) -> &'a str {
        let root = self.root.to_string_lossy();
        match path.strip_prefix(root.as_ref()) {
            Some(rest) if rest.starts_with('/') => &rest[1..],
            _ => path,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variant_specs() {
        let x86 = Some(Target::X86_64);
        let v = VariantSpec::parse_on("asan", x86).unwrap();
        assert_eq!((v.name.as_str(), v.kind, v.target), ("asan", Kind::Asan, Target::X86_64));
        let v = VariantSpec::parse_on("lto@riscv64", x86).unwrap();
        assert_eq!((v.name.as_str(), v.kind, v.target), ("lto@riscv64", Kind::Lto, Target::Riscv64));
        assert_eq!(VariantSpec::parse_on("plain@x86_64", x86).unwrap().name, "plain");
        let v = VariantSpec::parse_on("cov@riscv64", x86).unwrap();
        assert_eq!((v.name.as_str(), v.kind, v.target), ("cov@riscv64", Kind::Cov, Target::Riscv64));
        assert!(VariantSpec::parse_on("msan", x86).is_err());
        assert!(VariantSpec::parse_on("plain@arm", x86).is_err());
    }

    #[test]
    fn the_unsuffixed_variant_is_the_machines_own_architecture() {
        // On a RISC-V machine `plain` is the native RISC-V build and x86-64 is the cross target.
        let rv = Some(Target::Riscv64);
        let v = VariantSpec::parse_on("plain", rv).unwrap();
        assert_eq!((v.name.as_str(), v.target), ("plain", Target::Riscv64));
        let v = VariantSpec::parse_on("asan@riscv64", rv).unwrap();
        assert_eq!((v.name.as_str(), v.target), ("asan", Target::Riscv64));
        let v = VariantSpec::parse_on("plain@x86_64", rv).unwrap();
        assert_eq!((v.name.as_str(), v.target), ("plain@x86_64", Target::X86_64));
        assert_eq!(VariantSpec::parse_on("lto@host", rv).unwrap().target, Target::Riscv64);
        // On a machine abyss cannot build for, a target has to be named.
        assert!(VariantSpec::parse_on("plain", None).is_err());
        let v = VariantSpec::parse_on("plain@riscv64", None).unwrap();
        assert_eq!((v.name.as_str(), v.target), ("plain@riscv64", Target::Riscv64));
        assert_eq!(VariantSpec::parse("plain").ok().map(|v| v.target), Target::host());
    }
}
