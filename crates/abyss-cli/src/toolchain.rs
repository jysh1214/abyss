//! Finding the pinned clang and building the compiler plugin for it.

use abyss_db::project::Project;
use anyhow::{anyhow, bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The plugin is compiled from this source on first use, against whatever LLVM the
/// configured clang belongs to. Nothing of the toolchain itself is rebuilt.
const PLUGIN_SOURCE: &str = include_str!("../../../plugin/abyss_plugin.cpp");

/// LLVM release series the plugin source is written for, with the exact releases it has
/// been built and run against. Supporting a new series means porting
/// `plugin/abyss_plugin.cpp` to its C++ API and adding it here.
///
/// The list holds the most recent three to five series; older ones are dropped (see
/// docs/internals.md). `tests/matrix.sh` runs the end-to-end checks against each.
pub const SUPPORTED_LLVM: &[(&str, &[&str])] = &[("22.1", &["22.1.6"]), ("23.1", &["23.1.0"])];

/// True if `version` (as `clang --version` prints it, e.g. `23.1.0`) is in a supported series.
pub fn is_supported(version: &str) -> bool {
    SUPPORTED_LLVM.iter().any(|(series, _)| version == *series || version.starts_with(&format!("{series}.")))
}

/// The supported series, for messages: `23.1`.
pub fn supported_text() -> String {
    SUPPORTED_LLVM.iter().map(|(series, _)| *series).collect::<Vec<_>>().join(", ")
}

#[derive(Debug, Clone)]
pub struct Toolchain {
    pub clang: PathBuf,
    pub clangxx: PathBuf,
    pub bin: PathBuf,
    pub version: String,
}

#[derive(Debug, Clone)]
pub struct Plugins {
    /// For clang: `-fplugin=` and `-fpass-plugin=`.
    pub plugin: PathBuf,
    /// For lld in LTO links: `--load-pass-plugin=`.
    pub pass: PathBuf,
}

pub fn which(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return p.is_file().then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(name)).find(|p| p.is_file())
}

pub fn fnv_hex(data: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

fn clang_version(clang: &Path) -> Result<String> {
    let out = Command::new(clang)
        .arg("--version")
        .output()
        .with_context(|| format!("running {} --version", clang.display()))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let version = text
        .lines()
        .find_map(|l| l.split("clang version ").nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .ok_or_else(|| anyhow!("{} does not look like clang (no `clang version` in its output)", clang.display()))?;
    Ok(version.to_string())
}

/// The clang to use: the project's configured one, else `$ABYSS_CLANG`, else `clang`
/// from PATH.
pub fn resolve(project: &Project) -> Result<Toolchain> {
    let config = project.config();
    let candidate = config
        .clang
        .clone()
        .or_else(|| std::env::var("ABYSS_CLANG").ok().filter(|s| !s.is_empty()))
        .or_else(|| which("clang").map(|p| p.to_string_lossy().to_string()));
    let Some(candidate) = candidate else {
        bail!("no clang configured and none on PATH; run `abyss init --clang /path/to/bin/clang`");
    };
    let clang = which(&candidate).ok_or_else(|| anyhow!("clang not found at `{candidate}`"))?;
    let clang = clang.canonicalize().unwrap_or(clang);
    // `clang` is usually a symlink to clang-NN; its siblings live next to the link target.
    let bin = clang.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let clangxx = bin.join("clang++");
    let version = clang_version(&clang)?;
    Ok(Toolchain { clangxx: if clangxx.is_file() { clangxx } else { clang.clone() }, clang, bin, version })
}

fn cache_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_CACHE_HOME").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir).join("abyss");
    }
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home).join(".cache").join("abyss"),
        None => std::env::temp_dir().join("abyss-cache"),
    }
}

/// Build (or reuse) the plugin pair for this toolchain.
pub fn ensure_plugins(tc: &Toolchain) -> Result<Plugins> {
    let dir = cache_dir().join("plugins").join(format!("{}-{}", tc.version, &fnv_hex(PLUGIN_SOURCE.as_bytes())[..10]));
    let plugins = Plugins { plugin: dir.join("abyss_plugin.so"), pass: dir.join("abyss_pass.so") };
    if plugins.plugin.is_file() && plugins.pass.is_file() {
        return Ok(plugins);
    }
    let llvm_config = tc.bin.join("llvm-config");
    if !llvm_config.is_file() {
        bail!(
            "cannot build the abyss plugin: no llvm-config next to {} (the LLVM installation must include \
             its headers and llvm-config)",
            tc.clang.display()
        );
    }
    let flags = Command::new(&llvm_config).arg("--cxxflags").output().context("running llvm-config --cxxflags")?;
    if !flags.status.success() {
        bail!("llvm-config --cxxflags failed: {}", String::from_utf8_lossy(&flags.stderr).trim());
    }
    let flags: Vec<String> = String::from_utf8_lossy(&flags.stdout).split_whitespace().map(|s| s.to_string()).collect();
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let source = dir.join("abyss_plugin.cpp");
    std::fs::write(&source, PLUGIN_SOURCE)?;
    let cxx = std::env::var("CXX").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "c++".to_string());

    eprintln!("abyss: building the compiler plugin for LLVM {} (once per LLVM version) ...", tc.version);
    let spawn = |out: &Path, pass_only: bool| -> Result<std::process::Child> {
        let mut cmd = Command::new(&cxx);
        cmd.args(&flags).args(["-fPIC", "-shared", "-O1", "-w"]);
        if pass_only {
            cmd.arg("-DABYSS_PASS_ONLY");
        }
        cmd.arg(&source).arg("-o").arg(out).stdout(Stdio::null()).stderr(Stdio::piped());
        cmd.spawn().with_context(|| format!("starting {cxx}"))
    };
    // Unique temporary names, so two abyss processes building at once do not collide.
    let tmp_plugin = dir.join(format!("abyss_plugin.{}.tmp", std::process::id()));
    let tmp_pass = dir.join(format!("abyss_pass.{}.tmp", std::process::id()));
    let jobs = [(spawn(&tmp_plugin, false)?, &tmp_plugin, &plugins.plugin), (spawn(&tmp_pass, true)?, &tmp_pass, &plugins.pass)];
    for (child, tmp, dest) in jobs {
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let _ = std::fs::remove_file(tmp);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let tail: Vec<&str> = stderr.lines().filter(|l| l.contains("error")).take(8).collect();
            bail!(
                "building the abyss plugin against LLVM {} failed (the plugin is written for LLVM {}):\n{}",
                tc.version,
                supported_text(),
                if tail.is_empty() { stderr.lines().take(8).collect::<Vec<_>>().join("\n") } else { tail.join("\n") }
            );
        }
        std::fs::rename(tmp, dest)?;
    }
    Ok(plugins)
}

/// Label for the source revision being built: explicit, else `$ABYSS_REV`, else the git
/// commit (with `-dirty` when the tree has changes), else `work`.
pub fn revision_label(root: &Path, explicit: Option<&str>) -> String {
    if let Some(label) = explicit {
        return label.to_string();
    }
    if let Ok(label) = std::env::var("ABYSS_REV") {
        if !label.is_empty() {
            return label;
        }
    }
    let git = |args: &[&str]| -> Option<String> {
        let out = Command::new("git").arg("-C").arg(root).args(args).stderr(Stdio::null()).output().ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    match git(&["rev-parse", "--short", "HEAD"]) {
        Some(commit) if !commit.is_empty() => {
            let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).map(|s| !s.is_empty()).unwrap_or(false);
            if dirty {
                format!("{commit}-dirty")
            } else {
                commit
            }
        }
        _ => "work".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_versions_are_matched_by_series() {
        assert!(is_supported("23.1.0"));
        assert!(is_supported("23.1.7"));
        assert!(is_supported("22.1.6"));
        assert!(is_supported("22.1.1"), "every patch release of a series counts");
        assert!(!is_supported("23.10.0"), "23.10 is not in the 23.1 series");
        assert!(!is_supported("21.1.8"));
        assert!(!is_supported("23.0.0git"), "a development snapshot is not a release series");
        assert_eq!(supported_text(), "22.1, 23.1");
        // Oldest first, so the list reads like the support window.
        let series: Vec<&str> = SUPPORTED_LLVM.iter().map(|(s, _)| *s).collect();
        let mut sorted = series.clone();
        sorted.sort_by_key(|s| s.split('.').map(|n| n.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>());
        assert_eq!(series, sorted);
        assert!((1..=5).contains(&series.len()), "the support window is at most five series");
    }
}
