//! `alakir-deploy` CLI: declarative `alakir.toml` checker, Cargo+Pulley64 AOT builder,
//! Ed25519 `ALKRAP01` signer, and `:8443` mTLS deployer for AlakirOS.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use alakir_deploy::{
    MtlsClient, build_app_bundle, https_mtls_request, load_deploy_key, parse_alakir_toml,
    resolve_next_version,
};

fn usage() -> ! {
    eprintln!(
        "Usage:
  alakir-deploy check  [--manifest alakir.toml] [--features f1,f2] [--allow-external-wasm]
  alakir-deploy build  [--manifest alakir.toml] --key deploy.key --version <N> --out app.alkrap [--features f1,f2] [--allow-external-wasm]
  alakir-deploy deploy [--manifest alakir.toml] --key deploy.key [--version <N>] \\
                       --endpoint https://127.0.0.1:8443 [--sni node-1.alakir.internal] \\
                       --ca ca.pem --cert admin.pem --cert-key admin.key [--features f1,f2] [--allow-external-wasm]"
    );
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
    }
    let subcmd = args[1].as_str();
    let mut manifest_path = PathBuf::from("alakir.toml");
    let mut key_path: Option<PathBuf> = env::var("ALAKIR_DEPLOY_KEY").ok().map(PathBuf::from);
    let mut version: Option<u64> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut endpoint: Option<String> = None;
    let mut sni: Option<String> = None;
    let mut ca_pem: Option<PathBuf> = None;
    let mut cert_pem: Option<PathBuf> = None;
    let mut cert_key: Option<PathBuf> = None;
    let mut extra_features: Vec<String> = Vec::new();
    let mut allow_external_wasm = false;

    let mut i = 2usize;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" => {
                i += 1;
                manifest_path = PathBuf::from(args.get(i).unwrap_or_else(|| usage()));
            }
            "--key" => {
                i += 1;
                key_path = Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage())));
            }
            "--version" => {
                i += 1;
                let v = args
                    .get(i)
                    .unwrap_or_else(|| usage())
                    .parse::<u64>()
                    .unwrap_or_else(|_| {
                        eprintln!("invalid --version");
                        process::exit(2);
                    });
                version = Some(v);
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage())));
            }
            "--endpoint" => {
                i += 1;
                endpoint = Some(args.get(i).unwrap_or_else(|| usage()).clone());
            }
            "--sni" => {
                i += 1;
                sni = Some(args.get(i).unwrap_or_else(|| usage()).clone());
            }
            "--ca" => {
                i += 1;
                ca_pem = Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage())));
            }
            "--cert" => {
                i += 1;
                cert_pem = Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage())));
            }
            "--cert-key" => {
                i += 1;
                cert_key = Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage())));
            }
            "--features" => {
                i += 1;
                let raw = args.get(i).unwrap_or_else(|| usage());
                for f in raw.split(',') {
                    let f = f.trim();
                    if !f.is_empty() {
                        extra_features.push(String::from(f));
                    }
                }
            }
            "--allow-external-wasm" => {
                allow_external_wasm = true;
            }
            "-h" | "--help" => usage(),
            other => {
                eprintln!("unknown argument: {other}");
                usage();
            }
        }
        i += 1;
    }

    let res: Result<(), String> = match subcmd {
        "check" => (|| {
            let toml_str = fs::read_to_string(&manifest_path)
                .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
            let parsed = parse_alakir_toml(&toml_str, version.unwrap_or(1), &extra_features)?;
            println!(
                "alakir-deploy check OK: app={} objects={} unique_sources={} dbs={} streams={} secrets={}",
                parsed.manifest.app_name,
                parsed.manifest.objects.len(),
                parsed.manifest.modules.len(),
                parsed.manifest.databases.len(),
                parsed.manifest.streams.len(),
                parsed.manifest.secrets.len(),
            );
            Ok(())
        })(),
        "build" => (|| {
            let kp = key_path.ok_or_else(|| String::from("missing --key <deploy.key>"))?;
            let ver = version.ok_or_else(|| String::from("missing --version <N>"))?;
            let out = out_path.ok_or_else(|| String::from("missing --out <app.alkrap>"))?;
            let (seed, pub_opt) = load_deploy_key(&kp)?;
            let built = build_app_bundle(
                &manifest_path,
                &seed,
                pub_opt.as_ref(),
                ver,
                &extra_features,
                allow_external_wasm,
            )?;
            fs::write(&out, &built.bundle_bytes)
                .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
            println!(
                "alakir-deploy build OK: app={} v{} objects={} modules={} manifest={}B bundle={}B -> {}",
                built.app_name,
                built.version,
                built.object_count,
                built.module_count,
                built.manifest_bytes.len(),
                built.bundle_bytes.len(),
                out.display()
            );
            Ok(())
        })(),
        "deploy" => (|| {
            let kp = key_path.ok_or_else(|| String::from("missing --key <deploy.key>"))?;
            let ep = endpoint.ok_or_else(|| String::from("missing --endpoint https://host:port"))?;
            let ca = ca_pem.ok_or_else(|| String::from("missing --ca <ca.pem>"))?;
            let cert = cert_pem.ok_or_else(|| String::from("missing --cert <admin.pem>"))?;
            let ckey = cert_key.ok_or_else(|| String::from("missing --cert-key <admin.key>"))?;
            let (seed, pub_opt) = load_deploy_key(&kp)?;

            let toml_str = fs::read_to_string(&manifest_path)
                .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
            let preview = parse_alakir_toml(&toml_str, 1, &extra_features)?;
            let mtls = MtlsClient {
                endpoint: &ep,
                sni_override: sni.as_deref(),
                ca_pem: &ca,
                cert_pem: &cert,
                key_pem: &ckey,
            };
            let resolved_ver = match version {
                Some(v) => v,
                None => resolve_next_version(&mtls, &preview.manifest.app_name)?,
            };

            let built = build_app_bundle(
                &manifest_path,
                &seed,
                pub_opt.as_ref(),
                resolved_ver,
                &extra_features,
                allow_external_wasm,
            )?;
            let path = format!("/admin/deploy/{}", built.app_name);
            let (status, resp_body) =
                https_mtls_request(&mtls, "POST", &path, &built.bundle_bytes)?;
            println!(
                "alakir-deploy deploy: HTTP {status} {}",
                resp_body.trim()
            );
            if status != 200 {
                return Err(format!("deploy failed with HTTP {status}: {}", resp_body.trim()));
            }
            Ok(())
        })(),
        other => {
            eprintln!("unknown subcommand: {other}");
            usage();
        }
    };

    if let Err(e) = res {
        eprintln!("alakir-deploy error: {e}");
        process::exit(1);
    }
}
