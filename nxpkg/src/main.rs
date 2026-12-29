//! `nxpkg` — host package tool backed by the shared `libneopkg` engine.
//!
//! Keeps the historical CLI (`create`, `extract`, `list`, `info`, `verify`)
//! while using the same NXP1 parser/builder, SHA-256 hashes, footer and
//! Ed25519 signature block as NeoDOS and NeoDev (no duplicate format code).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use libneopkg::{build_package_into, parse, BuildFile, BuildSpec, PackageKind, TrustStore};

fn usage() {
    eprintln!("Usage: nxpkg <command> [options]");
    eprintln!();
    eprintln!("Commands:");
    eprintln!("  create  <dir> <output.nxp> [--sign-key <hex|@file>] [--kind <kind>]");
    eprintln!("  extract <nxp> <output-dir>");
    eprintln!("  list    <nxp>");
    eprintln!("  info    <nxp>");
    eprintln!("  verify  <nxp> [--sign-key <hex|@file>]");
}

fn parse_seed(text: &str) -> Option<[u8; 32]> {
    let raw = if let Some(path) = text.strip_prefix('@') {
        fs::read_to_string(path).ok()?.trim().to_string()
    } else {
        text.trim().to_string()
    };
    let bytes = libneopkg::hex_decode(&raw)?;
    if bytes.len() != 32 {
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Some(seed)
}

fn collect(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) -> std::io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect(root, &path, out)?;
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if rel == "neopkg.toml" {
                continue;
            }
            out.push((rel, fs::read(&path)?));
        }
    }
    Ok(())
}

fn read_manifest(dir: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(text) = fs::read_to_string(dir.join("neopkg.toml")) else {
        return map;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let mut value = v.trim().to_string();
            if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
                value = value[1..value.len() - 1].to_string();
            }
            map.insert(k.trim().to_string(), value);
        }
    }
    map
}

fn cmd_create(args: &[String]) -> i32 {
    if args.len() < 2 {
        usage();
        return 1;
    }
    let dir = PathBuf::from(&args[0]);
    let output = PathBuf::from(&args[1]);
    let manifest = read_manifest(&dir);
    let name = manifest.get("name").cloned().unwrap_or_else(|| {
        dir.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string()
    });
    let version = manifest
        .get("version")
        .cloned()
        .unwrap_or_else(|| "1.0.0".into());
    let description = manifest.get("description").cloned().unwrap_or_default();
    let author = manifest.get("author").cloned().unwrap_or_default();
    let license = manifest.get("license").cloned().unwrap_or_default();
    let mut kind = manifest
        .get("kind")
        .and_then(|k| PackageKind::parse(k))
        .unwrap_or_else(|| PackageKind::from_legacy_name(&name));
    let release = manifest
        .get("release")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let min_os = manifest.get("min_os").cloned().unwrap_or_default();
    let mut sign_seed = None;
    let mut i = 2usize;
    while i < args.len() {
        match args[i].as_str() {
            "--sign-key" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: --sign-key requires a value");
                    return 1;
                }
                sign_seed = parse_seed(&args[i]);
                if sign_seed.is_none() {
                    eprintln!("ERROR: invalid --sign-key (64 hex chars or @file)");
                    return 1;
                }
            }
            "--kind" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: --kind requires a value");
                    return 1;
                }
                kind = match PackageKind::parse(&args[i]) {
                    Some(k) => k,
                    None => {
                        eprintln!("ERROR: invalid --kind");
                        return 1;
                    }
                };
            }
            other => {
                eprintln!("ERROR: unknown option {other}");
                return 1;
            }
        }
        i += 1;
    }
    let mut files = Vec::new();
    if let Err(e) = collect(&dir, &dir, &mut files) {
        eprintln!("ERROR: cannot read {}: {e}", dir.display());
        return 1;
    }
    if files.is_empty() {
        eprintln!("ERROR: no files found in {}", dir.display());
        return 1;
    }
    let build_files: Vec<BuildFile<'_>> = files
        .iter()
        .map(|(p, d)| BuildFile {
            path: p,
            data: d,
            flags: if p.ends_with(".nxe") || p.ends_with(".nxl") {
                1
            } else if p.ends_with(".nlt") {
                4
            } else {
                0
            },
        })
        .collect();
    let spec = BuildSpec {
        name: &name,
        version: &version,
        description: &description,
        author: &author,
        license: &license,
        arch: "x86_64",
        kind,
        core: false,
        boot: false,
        no_kernel: true,
        min_os: &min_os,
        release_counter: release,
        deps: &[],
        optional_deps: &[],
        conflicts: &[],
        replaces: &[],
        provides: &[],
        scripts: ["", "", "", ""],
        files: &build_files,
        sign_seed,
    };
    let mut buf = vec![0u8; 64 * 1024 * 1024];
    let n = match build_package_into(&mut buf, &spec) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("ERROR: {e:?}");
            return 1;
        }
    };
    if let Err(e) = fs::write(&output, &buf[..n]) {
        eprintln!("ERROR: cannot write {}: {e}", output.display());
        return 1;
    }
    println!(
        "nxp: {} file(s){} -> {} ({} bytes)",
        files.len(),
        if sign_seed.is_some() { " signed" } else { "" },
        output.display(),
        n
    );
    0
}

fn read_nxp(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn cmd_extract(args: &[String]) -> i32 {
    if args.len() < 2 {
        usage();
        return 1;
    }
    let data = match read_nxp(&args[0]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 1;
        }
    };
    let parsed = match parse(&data) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ERROR: invalid NXP: {e:?}");
            return 1;
        }
    };
    if let Err(e) = parsed.verify() {
        eprintln!("ERROR: verify failed: {e:?}");
        return 1;
    }
    let out = Path::new(&args[1]);
    for f in parsed.files() {
        let dst = out.join(f.path);
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(e) = fs::write(&dst, f.data) {
            eprintln!("ERROR: {}: {e}", dst.display());
            return 1;
        }
    }
    0
}

fn cmd_list(args: &[String]) -> i32 {
    if args.is_empty() {
        usage();
        return 1;
    }
    let data = match read_nxp(&args[0]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 1;
        }
    };
    match parse(&data) {
        Ok(parsed) => {
            for f in parsed.files() {
                println!("{:08x} {:>8} {}", f.crc32, f.data.len(), f.path);
            }
            0
        }
        Err(e) => {
            eprintln!("ERROR: invalid NXP: {e:?}");
            1
        }
    }
}

fn cmd_info(args: &[String]) -> i32 {
    if args.is_empty() {
        usage();
        return 1;
    }
    let data = match read_nxp(&args[0]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 1;
        }
    };
    match parse(&data).and_then(|p| Ok((p, p.meta()?))) {
        Ok((parsed, meta)) => {
            println!("Name: {}", meta.name);
            println!("Version: {}", meta.version);
            println!("Kind: {}", meta.kind.as_str());
            println!("Arch: {}", meta.arch);
            println!("Description: {}", meta.description);
            println!("Author: {}", meta.author);
            println!("License: {}", meta.license);
            println!("Release: {}", meta.release_counter);
            println!("Signed: {}", parsed.is_signed());
            println!("Files: {}", parsed.header.entry_count);
            for dep in &meta.deps {
                println!("Dep: {} {}", dep.name, dep.req);
            }
            0
        }
        Err(e) => {
            eprintln!("ERROR: invalid NXP: {e:?}");
            1
        }
    }
}

fn cmd_verify(args: &[String]) -> i32 {
    if args.is_empty() {
        usage();
        return 1;
    }
    let mut key_seed = None;
    if args.len() >= 3 && args[1] == "--sign-key" {
        key_seed = parse_seed(&args[2]);
        if key_seed.is_none() {
            eprintln!("ERROR: invalid --sign-key");
            return 1;
        }
    }
    let data = match read_nxp(&args[0]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 1;
        }
    };
    let parsed = match parse(&data) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ERROR: invalid NXP: {e:?}");
            return 1;
        }
    };
    if let Err(e) = parsed.verify() {
        eprintln!("ERROR: integrity failed: {e:?}");
        return 1;
    }
    if let Some(seed) = key_seed {
        let mut trust = TrustStore::new();
        if let Some(pk) = libneopkg::public_from_seed(&seed) {
            trust.add_key(pk);
        }
        if let Err(e) = parsed.verify_trusted(&trust) {
            eprintln!("ERROR: signature failed: {e:?}");
            return 1;
        }
    }
    println!(
        "OK: {} {} ({} files, signed={})",
        parsed.manifest_str(b"NAME").unwrap_or("?"),
        parsed.manifest_str(b"VER ").unwrap_or("?"),
        parsed.header.entry_count,
        parsed.is_signed()
    );
    0
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        process::exit(1);
    }
    let code = match args[0].as_str() {
        "create" | "c" => cmd_create(&args[1..]),
        "extract" | "x" => cmd_extract(&args[1..]),
        "list" | "ls" | "l" => cmd_list(&args[1..]),
        "info" | "i" => cmd_info(&args[1..]),
        "verify" | "v" => cmd_verify(&args[1..]),
        _ => {
            eprintln!("Unknown command: {}", args[0]);
            usage();
            1
        }
    };
    process::exit(code);
}
