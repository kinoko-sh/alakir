use std::collections::BTreeMap;
use std::sync::Arc;

use alakir::pg_archive::{
    ArchiveTarget, PutCondOutcome, PutCondition, get_object_with_etag, put_object_conditional,
    s3_cost_snapshot,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use ring::digest::{SHA256, digest};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

fn quoted_sha256_etag(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    let mut hex = String::with_capacity(64);
    for b in d.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("\"{hex}\"")
}

type ObjectStore = Arc<Mutex<BTreeMap<String, (Vec<u8>, String)>>>;

async fn spawn_conditional_s3_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store: ObjectStore = Arc::new(Mutex::new(BTreeMap::new()));

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let store = store.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let store = store.clone();
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        let if_match = req
                            .headers()
                            .get("if-match")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let if_none_match = req
                            .headers()
                            .get("if-none-match")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .unwrap()
                            .to_bytes()
                            .to_vec();

                        let mut guard = store.lock().await;
                        match method {
                            Method::PUT => {
                                if let Some(inm) = if_none_match.as_deref()
                                    && inm == "*"
                                    && guard.contains_key(&path)
                                {
                                    return Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(StatusCode::PRECONDITION_FAILED)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    );
                                }
                                if let Some(im) = if_match.as_deref() {
                                    let current_etag = guard.get(&path).map(|(_, e)| e.as_str());
                                    if current_etag != Some(im) {
                                        return Ok(Response::builder()
                                            .status(StatusCode::PRECONDITION_FAILED)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                }
                                let etag = quoted_sha256_etag(&body);
                                guard.insert(path, (body, etag.clone()));
                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header("etag", etag)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap())
                            }
                            Method::GET => match guard.get(&path) {
                                Some((data, etag)) => Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header("etag", etag.as_str())
                                    .body(Full::new(Bytes::from(data.clone())))
                                    .unwrap()),
                                None => Ok(Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()),
                            },
                            _ => Ok(Response::builder()
                                .status(StatusCode::METHOD_NOT_ALLOWED)
                                .body(Full::new(Bytes::new()))
                                .unwrap()),
                        }
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    format!("http://{addr}")
}

async fn exercise_conditional_target(target: &ArchiveTarget) {
    let key = "streams/orders/p0/manifest.cbor";

    // Create-once succeeds with IfNoneMatch.
    let first = put_object_conditional(target, key, b"v1".to_vec(), PutCondition::IfNoneMatch)
        .await
        .expect("initial IfNoneMatch put");
    let etag1 = match first {
        PutCondOutcome::Written(Some(e)) => e,
        other => panic!("expected Written(Some(etag)), got {other:?}"),
    };

    // Second IfNoneMatch fails closed with PreconditionFailed.
    let dup = put_object_conditional(target, key, b"v1-dup".to_vec(), PutCondition::IfNoneMatch)
        .await
        .expect("dup IfNoneMatch");
    assert_eq!(dup, PutCondOutcome::PreconditionFailed);

    // Reading returns exact bytes + matching ETag.
    let (bytes, fetched_etag) = get_object_with_etag(target, key)
        .await
        .expect("get_object_with_etag");
    assert_eq!(bytes, b"v1");
    assert_eq!(fetched_etag.as_deref(), Some(etag1.as_str()));

    // Conditional update with matching ETag succeeds and rotates ETag.
    let second = put_object_conditional(
        target,
        key,
        b"v2".to_vec(),
        PutCondition::IfMatch(etag1.clone()),
    )
    .await
    .expect("IfMatch update");
    let etag2 = match second {
        PutCondOutcome::Written(Some(e)) => e,
        other => panic!("expected Written(Some(etag2)), got {other:?}"),
    };
    assert_ne!(etag1, etag2);

    // Stale writer using etag1 is deterministically rejected with PreconditionFailed!
    let stale = put_object_conditional(
        target,
        key,
        b"zombie-v2".to_vec(),
        PutCondition::IfMatch(etag1),
    )
    .await
    .expect("stale IfMatch");
    assert_eq!(stale, PutCondOutcome::PreconditionFailed);

    // Concurrent writers racing on etag2: strictly 1 wins, all others get PreconditionFailed.
    let mut handles = Vec::new();
    for i in 0..8usize {
        let t = target.clone();
        let e = etag2.clone();
        handles.push(tokio::spawn(async move {
            put_object_conditional(
                &t,
                key,
                format!("racer-{i}").into_bytes(),
                PutCondition::IfMatch(e),
            )
            .await
            .unwrap()
        }));
    }
    let mut wins = 0usize;
    let mut conflicts = 0usize;
    for h in handles {
        match h.await.unwrap() {
            PutCondOutcome::Written(_) => wins += 1,
            PutCondOutcome::PreconditionFailed => conflicts += 1,
        }
    }
    assert_eq!(wins, 1, "exactly one racer must win If-Match CAS");
    assert_eq!(conflicts, 7);
}

#[tokio::test]
async fn conditional_put_works_over_http_s3_and_tracks_streams_costs() {
    let endpoint = spawn_conditional_s3_server().await;
    let target = ArchiveTarget {
        uri: "s3://test-bucket/cluster".to_string(),
        endpoint: Some(endpoint),
        region: "us-east-1".to_string(),
        creds: None,
    };
    let before = s3_cost_snapshot(0)
        .by_subsystem
        .get("streams")
        .map_or(0, |c| c.puts);
    exercise_conditional_target(&target).await;
    let after = s3_cost_snapshot(0)
        .by_subsystem
        .get("streams")
        .map_or(0, |c| c.puts);
    assert!(after > before, "streams S3 cost bucket should increment");
}

#[tokio::test]
async fn conditional_put_works_over_file_target() {
    let dir = std::env::temp_dir().join(format!(
        "alakir-s3-cond-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let target = ArchiveTarget::file(&dir);
    exercise_conditional_target(&target).await;
    let _ = std::fs::remove_dir_all(&dir);
}
