//! Embedded Web UI asset server with immutable caching for hashed assets and SPA deep-link fallback.

use crate::http::HttpResponse;

include!(concat!(env!("OUT_DIR"), "/ui_assets.rs"));

const IMMUTABLE_CACHE: &str = "public, max-age=31536000, immutable";
const NO_CACHE: &str = "no-cache";

const DEV_STUB_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><title>ALAKIR — Console (dev stub)</title></head>
<body style="font-family:monospace;padding:24px;background:#f6f4ee;color:#10263a">
<h3>Alakir UI bundle not embedded in this build</h3>
<p>Build with <code>ALAKIR_UI_DIST=ui/dist cargo build</code>, run <code>cd ui &amp;&amp; bun run dev</code>, or build via <code>nix build</code>.</p>
</body>
</html>"#;

/// Serve an embedded SPA asset or fall back to `index.html` for client-side deep links.
pub fn serve(subpath: &[&str], head_only: bool) -> HttpResponse {
    serve_from(UI_ASSETS, subpath, head_only)
}

fn serve_from(
    assets: &[(&'static str, &'static str, &'static [u8])],
    subpath: &[&str],
    head_only: bool,
) -> HttpResponse {
    if subpath
        .iter()
        .any(|s| *s == ".." || s.contains('\\') || s.contains('\0'))
    {
        return HttpResponse::error(400, "invalid asset path");
    }

    let joined: String = subpath
        .iter()
        .copied()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/");

    let lookup_key = if joined.is_empty() {
        "index.html"
    } else {
        joined.as_str()
    };

    if let Some((_, mime, bytes)) = assets.iter().find(|(p, _, _)| *p == lookup_key) {
        let cache = if lookup_key.starts_with("assets/") {
            IMMUTABLE_CACHE
        } else {
            NO_CACHE
        };
        return build_asset_response(mime, bytes, cache, head_only);
    }

    // Missing hashed/static asset must 404 (never return index.html for a missing JS/CSS chunk).
    if lookup_key.starts_with("assets/") {
        return HttpResponse::error(404, "asset not found");
    }

    // SPA deep-link fallback: serve index.html so client-side routes work on hard reload.
    if let Some((_, mime, bytes)) = assets.iter().find(|(p, _, _)| *p == "index.html") {
        return build_asset_response(mime, bytes, NO_CACHE, head_only);
    }

    build_asset_response(
        "text/html; charset=utf-8",
        DEV_STUB_HTML.as_bytes(),
        NO_CACHE,
        head_only,
    )
}

fn build_asset_response(
    mime: &'static str,
    bytes: &[u8],
    cache_control: &'static str,
    head_only: bool,
) -> HttpResponse {
    let resp = if head_only {
        HttpResponse::head(200, mime, bytes.len() as u64)
    } else {
        HttpResponse::bytes(200, mime, bytes.to_vec())
    };
    resp.with_cache_control(cache_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_ASSETS: &[(&str, &str, &[u8])] = &[
        (
            "assets/app-abc123.js",
            "text/javascript; charset=utf-8",
            b"console.log('ok');",
        ),
        (
            "index.html",
            "text/html; charset=utf-8",
            b"<!doctype html><html><body>SPA</body></html>",
        ),
    ];

    #[test]
    fn serves_hashed_asset_with_immutable_cache_and_404s_missing_assets() {
        let ok = serve_from(TEST_ASSETS, &["assets", "app-abc123.js"], false);
        assert_eq!(ok.status, 200);
        assert_eq!(ok.content_type, "text/javascript; charset=utf-8");
        assert_eq!(ok.cache_control, Some(IMMUTABLE_CACHE));
        assert_eq!(ok.body, b"console.log('ok');");

        let miss = serve_from(TEST_ASSETS, &["assets", "missing.js"], false);
        assert_eq!(miss.status, 404);
    }

    #[test]
    fn deep_links_fall_back_to_index_html_and_reject_traversal() {
        let deep = serve_from(
            TEST_ASSETS,
            &["system", "ci", "kinoko-sh", "alakir", "runs", "42"],
            false,
        );
        assert_eq!(deep.status, 200);
        assert_eq!(deep.content_type, "text/html; charset=utf-8");
        assert_eq!(deep.cache_control, Some(NO_CACHE));
        assert!(deep.body.starts_with(b"<!doctype html>"));

        let head = serve_from(TEST_ASSETS, &["apps"], true);
        assert_eq!(head.status, 200);
        assert!(head.body.is_empty());
        assert_eq!(head.head_content_length, Some(deep.body.len() as u64));

        let bad = serve_from(TEST_ASSETS, &["..", "etc", "passwd"], false);
        assert_eq!(bad.status, 400);
    }

    #[test]
    fn empty_assets_serves_dev_stub() {
        let stub = serve_from(&[], &[], false);
        assert_eq!(stub.status, 200);
        assert_eq!(stub.content_type, "text/html; charset=utf-8");
        assert!(String::from_utf8_lossy(&stub.body).contains("ALAKIR_UI_DIST"));
    }
}
