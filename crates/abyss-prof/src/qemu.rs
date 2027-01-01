//! Profiling under qemu user-mode with the abyss sampling plugin (`plugin/abyss_qemu.c`).
//!
//! Samples are taken every N executed guest instructions, so the result is an exact,
//! repeatable instruction-count profile. It says nothing about caches, pipelines or
//! wall-clock time on real hardware.

use crate::FrameLoc;
use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PLUGIN_SOURCE: &str = include_str!("../../../plugin/abyss_qemu.c");

fn fnv_hex(data: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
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

/// Build (or reuse) the plugin for the given emulator. The plugin interface is versioned
/// per QEMU release, so it is compiled against the `qemu-plugin.h` installed with it.
pub fn ensure_plugin(qemu: &str) -> Result<PathBuf> {
    let qemu_path = Path::new(qemu).canonicalize().with_context(|| format!("locating {qemu}"))?;
    let header_dir = qemu_path
        .parent()
        .and_then(|bin| bin.parent())
        .map(|prefix| prefix.join("include"))
        .filter(|inc| inc.join("qemu-plugin.h").is_file())
        .ok_or_else(|| {
            anyhow!(
                "no include/qemu-plugin.h next to {}; profiling under qemu needs the emulator's plugin header",
                qemu_path.display()
            )
        })?;
    let header = std::fs::read(header_dir.join("qemu-plugin.h"))?;
    let mut key = PLUGIN_SOURCE.as_bytes().to_vec();
    key.extend_from_slice(&header);
    let dir = cache_dir().join("qemu-plugins").join(&fnv_hex(&key)[..12]);
    let so = dir.join("abyss_qemu.so");
    if so.is_file() {
        return Ok(so);
    }
    std::fs::create_dir_all(&dir)?;
    let source = dir.join("abyss_qemu.c");
    std::fs::write(&source, PLUGIN_SOURCE)?;
    let glib = Command::new("pkg-config").args(["--cflags", "glib-2.0"]).output();
    let glib_flags: Vec<String> = match glib {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).split_whitespace().map(|s| s.to_string()).collect(),
        _ => vec!["-I/usr/include/glib-2.0".into(), "-I/usr/lib/glib-2.0/include".into()],
    };
    let cc = std::env::var("CC").ok().filter(|s| !s.is_empty() && !s.contains("abyss")).unwrap_or_else(|| "cc".into());
    let tmp = dir.join(format!("abyss_qemu.{}.tmp", std::process::id()));
    let out = Command::new(&cc)
        .args(["-shared", "-fPIC", "-O2"])
        .args(&glib_flags)
        .arg(format!("-I{}", header_dir.display()))
        .arg(&source)
        .arg("-o")
        .arg(&tmp)
        .output()
        .with_context(|| format!("starting {cc}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp);
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "building the qemu plugin failed (it needs a C compiler and the glib-2.0 headers):\n{}",
            stderr.lines().filter(|l| l.contains("error")).take(6).collect::<Vec<_>>().join("\n")
        );
    }
    std::fs::rename(&tmp, &so)?;
    Ok(so)
}

#[derive(Debug, Clone)]
pub struct QemuOptions {
    pub qemu: String,
    pub sysroot: Option<String>,
    /// Guest instructions between samples.
    pub period: u64,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: Vec<(String, String)>,
    pub scratch: PathBuf,
    /// The program does not end by itself: serve, then ask it to stop.
    pub serve: Option<abyss_gdb::Serve>,
}

#[derive(Debug, Clone, Default)]
pub struct QemuRecorded {
    pub exit_code: Option<i32>,
    /// The signal that ended the program, when one did.
    pub signal: Option<String>,
    /// How serving went, for a long-running program.
    pub served: Option<abyss_gdb::Served>,
    pub duration_ms: u64,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub samples_path: PathBuf,
}

pub fn record(opts: &QemuOptions) -> Result<QemuRecorded> {
    let plugin = ensure_plugin(&opts.qemu)?;
    std::fs::create_dir_all(&opts.scratch)?;
    let samples = opts.scratch.join("qemu-samples.txt");
    let (stdout_path, stderr_path) = (opts.scratch.join("stdout"), opts.scratch.join("stderr"));
    let mut cmd = Command::new(&opts.qemu);
    if let Some(sysroot) = &opts.sysroot {
        cmd.arg("-L").arg(sysroot);
    }
    cmd.arg("-plugin").arg(format!("{},out={},period={}", plugin.display(), samples.display(), opts.period.max(1)));
    cmd.arg(&opts.program).args(&opts.args).current_dir(&opts.cwd).envs(opts.env.iter().cloned());
    let started = std::time::Instant::now();
    cmd.stdin(Stdio::null()).stdout(std::fs::File::create(&stdout_path)?).stderr(std::fs::File::create(&stderr_path)?);
    let (status, served) = match &opts.serve {
        Some(serve) => {
            let mut child = cmd.spawn().with_context(|| format!("starting {}", opts.qemu))?;
            // A signal sent to the emulator is handed on to the program inside it.
            let emulator = |child: &std::process::Child| Some(child.id() as i32);
            let (status, served) = abyss_gdb::serve::supervise(&mut child, serve, &opts.cwd, &opts.scratch, &emulator, None);
            (status, Some(served))
        }
        None => (Some(cmd.status().with_context(|| format!("starting {}", opts.qemu))?), None),
    };
    let (exit_code, signal) = crate::ending(status);
    Ok(QemuRecorded {
        exit_code,
        signal,
        served,
        duration_ms: started.elapsed().as_millis() as u64,
        stdout_tail: crate::tail(&stdout_path, 4000),
        stderr_tail: crate::tail(&stderr_path, 4000),
        samples_path: samples,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct QemuSample {
    pub vcpu: i64,
    pub pc: u64,
    /// Link register at the time of the sample.
    pub ra: u64,
    /// Return addresses from the frame-pointer chain, innermost first.
    pub chain: Vec<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct QemuProfile {
    pub samples: Vec<QemuSample>,
    /// (start, end, file offset, path)
    pub mappings: Vec<(u64, u64, u64, String)>,
    /// (start_code, end_code, path)
    pub program: Option<(u64, u64, String)>,
    pub period: u64,
}

pub fn parse(text: &str) -> QemuProfile {
    let mut out = QemuProfile::default();
    let hex = |s: &str| u64::from_str_radix(s, 16).ok();
    // An emulator that was ended by a signal can leave half a record at the end; a
    // record counts only when its line is complete.
    let complete = match text.rfind('\n') {
        Some(last) => &text[..=last],
        None => "",
    };
    for line in complete.lines() {
        let mut parts = line.split(' ');
        match parts.next() {
            Some("S") => {
                let fields: Vec<&str> = parts.collect();
                if fields.len() < 3 {
                    continue;
                }
                let (Some(pc), Some(ra)) = (hex(fields[1]), hex(fields[2])) else { continue };
                out.samples.push(QemuSample {
                    vcpu: fields[0].parse().unwrap_or(0),
                    pc,
                    ra,
                    chain: fields[3..].iter().filter_map(|f| hex(f)).collect(),
                });
            }
            Some("M") => {
                let fields: Vec<&str> = line.splitn(5, ' ').collect();
                if let (5, Some(a), Some(b), Some(c)) = (fields.len(), hex(fields[1]), hex(fields[2]), hex(fields[3])) {
                    out.mappings.push((a, b, c, fields[4].to_string()));
                }
            }
            Some("X") => {
                let fields: Vec<&str> = line.splitn(4, ' ').collect();
                if let (4, Some(a), Some(b)) = (fields.len(), hex(fields[1]), hex(fields[2])) {
                    out.program = Some((a, b, fields[3].to_string()));
                }
            }
            Some("T") => out.period = parts.nth(1).and_then(|p| p.parse().ok()).unwrap_or(0),
            _ => {}
        }
    }
    out
}

/// Turn guest addresses into (file, address in file) and assemble each sample's stack.
pub fn locate(profile: &QemuProfile) -> Vec<(i64, Vec<FrameLoc>)> {
    let mut images: HashMap<String, Option<abyss_elf::Image>> = HashMap::new();
    let mut image_for = |path: &str| -> Option<*const abyss_elf::Image> {
        images
            .entry(path.to_string())
            .or_insert_with(|| abyss_elf::Image::load(Path::new(path)).ok())
            .as_ref()
            .map(|i| i as *const _)
    };
    // Resolve one guest address: (module path, address in file, start of its function).
    let mut resolve = |addr: u64| -> (Option<String>, u64, Option<u64>) {
        for (start, end, offset, path) in &profile.mappings {
            if addr >= *start && addr < *end {
                if let Some(image) = image_for(path) {
                    // SAFETY: images are never removed from the map while this closure lives.
                    let image = unsafe { &*image };
                    if let Some(vaddr) = image.offset_to_vaddr(addr - start + offset) {
                        return (Some(path.clone()), vaddr, image.function_containing(vaddr).map(|f| f.addr));
                    }
                }
                return (Some(path.clone()), addr - start + offset, None);
            }
        }
        (None, addr, None)
    };

    let mut out = Vec::with_capacity(profile.samples.len());
    for sample in &profile.samples {
        let leaf = resolve(sample.pc);
        let mut frames = vec![FrameLoc { module: leaf.0.clone(), addr: leaf.1 }];
        // The frame-pointer chain starts at the innermost function that set up a frame.
        // A leaf function that did not is only reachable through the link register,
        // which is meaningful when it points into a different function than the leaf
        // and is not already the first return address of the chain.
        if sample.ra != 0 && sample.chain.first() != Some(&sample.ra) {
            let link = resolve(sample.ra);
            if link.0.is_some() && link.2.is_some() && link.2 != leaf.2 {
                frames.push(FrameLoc { module: link.0, addr: link.1 });
            }
        }
        for &ret in &sample.chain {
            let r = resolve(ret);
            frames.push(FrameLoc { module: r.0, addr: r.1 });
        }
        out.push((sample.vcpu, frames));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plugin_output() {
        let text = "S 0 555555556bec 555555556bea 7fe5f871cfde\nS 1 10 0\nM 555555555000 555555558000 0 /x/demo\nX 555555556000 555555557890 /x/demo with space\nT 2 500000\n";
        let p = parse(text);
        assert_eq!(p.samples.len(), 2);
        assert_eq!(p.samples[0], QemuSample { vcpu: 0, pc: 0x555555556bec, ra: 0x555555556bea, chain: vec![0x7fe5f871cfde] });
        assert!(p.samples[1].chain.is_empty());
        assert_eq!(p.mappings[0], (0x555555555000, 0x555555558000, 0, "/x/demo".to_string()));
        assert_eq!(p.program.as_ref().unwrap().2, "/x/demo with space");
        assert_eq!(p.period, 500000);
    }

    #[test]
    fn a_file_cut_off_mid_record_loses_only_that_record() {
        // Records in the order the plugin writes them when the emulator is ended by a
        // signal: mappings first, no totals, the last sample half written.
        let text = "X 10000 20000 /x/srvd
M 10000 30000 0 /x/srvd
S 0 10a00 10b00 10c00
S 0 10a04 10b";
        let p = parse(text);
        assert_eq!(p.samples.len(), 1, "the half-written sample must not count");
        assert_eq!(p.samples[0].pc, 0x10a00);
        assert_eq!(p.mappings.len(), 1);
        assert_eq!(p.period, 0, "no totals record was written");
        assert!(parse("S 0 10a00 10b00").samples.is_empty());
    }
}
