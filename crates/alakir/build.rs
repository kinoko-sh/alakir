use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            let key = rel.to_string_lossy().replace('\\', "/");
            out.push((key, path));
        }
    }
}

fn mime_for(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "json" => "application/json",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=ALAKIR_UI_DIST");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let dest = out_dir.join("ui_assets.rs");

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    if let Ok(dist_env) = env::var("ALAKIR_UI_DIST") {
        let trimmed = dist_env.trim();
        if !trimmed.is_empty() {
            let root = PathBuf::from(trimmed);
            if root.is_dir() {
                println!("cargo:rerun-if-changed={}", root.display());
                collect_files(&root, &root, &mut files);
                files.sort_by(|a, b| a.0.cmp(&b.0));
            }
        }
    }

    let mut f = fs::File::create(&dest).expect("failed to create ui_assets.rs");
    writeln!(f, "pub static UI_ASSETS: &[(&str, &str, &[u8])] = &[").unwrap();
    for (rel, abs) in &files {
        let canon = fs::canonicalize(abs).unwrap_or_else(|_| abs.clone());
        println!("cargo:rerun-if-changed={}", canon.display());
        writeln!(
            f,
            "    ({rel:?}, {:?}, include_bytes!({:?})),",
            mime_for(rel),
            canon.to_string_lossy()
        )
        .unwrap();
    }
    writeln!(f, "];").unwrap();
}
