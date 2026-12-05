use std::collections::BTreeMap;

use alakir_core::capabilities::{
    Capabilities, CapabilityGraph, GraphNodeKind, KnownResources, StreamCapability, StreamOp,
    validate_capabilities,
};
use alakir_core::state::{ClusterState, Command, CommandOutcome};
use alakir_core::streams::{
    DEFAULT_STREAM_RETENTION_MS, KeyBloom, NewStreamRecord, PartitionManifest,
    STREAM_SEGMENT_MAGIC, StreamManifestError, StreamMode, StreamRecord, StreamSpec,
    TELEMETRY_STREAM, decode_segment, decode_segment_filtered, decode_segment_header_prefix,
    encode_segment, route_partition,
};
use alakir_core::types::StreamName;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, max: usize) -> usize {
        (self.next_u64() as usize) % max
    }

    fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = if max_len == 0 {
            0
        } else {
            self.range(max_len + 1)
        };
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }
}

#[test]
fn alst_segment_roundtrip_header_prefix_and_filtered_equivalence() {
    let mut rng = Rng::new(0x57ea_1001);
    let services = ["edge", "morphology", "alakir", "worker-a", "do-user"];
    let levels = ["debug", "info", "warn", "error"];

    for trial in 0..80 {
        let count = 1 + rng.range(40);
        let base_offset = rng.next_u64() % 100_000;
        let mut ts = 1_700_000_000_000_000_000u64 + rng.next_u64() % 1_000_000;
        let mut records = Vec::with_capacity(count);
        for i in 0..count {
            ts += 1 + (rng.next_u64() % 5000);
            let mut tags = BTreeMap::new();
            tags.insert(
                "service".to_string(),
                services[rng.range(services.len())].to_string(),
            );
            tags.insert(
                "level".to_string(),
                levels[rng.range(levels.len())].to_string(),
            );
            if rng.range(3) == 0 {
                tags.insert("extra".to_string(), format!("v{}", rng.range(10)));
            }
            let key = if rng.range(5) == 0 {
                Vec::new()
            } else {
                format!("trace-{:04x}", rng.range(25)).into_bytes()
            };
            records.push(StreamRecord {
                offset: base_offset + i as u64,
                ts_ns: ts,
                key,
                tags,
                payload: rng.bytes(256),
            });
        }

        let (hdr, encoded) = encode_segment(&records).expect("encode segment");
        assert!(encoded.starts_with(STREAM_SEGMENT_MAGIC));
        assert_eq!(hdr.min_offset, base_offset);
        assert_eq!(hdr.max_offset, base_offset + (count as u64) - 1);
        assert_eq!(hdr.record_count, count as u32);
        assert_eq!(hdr.min_ts_ns, records.first().unwrap().ts_ns);
        assert_eq!(hdr.max_ts_ns, records.last().unwrap().ts_ns);

        // Full decode matches byte-for-byte.
        let (dec_hdr, dec_records) = decode_segment(&encoded).expect("decode segment");
        assert_eq!(dec_hdr, hdr);
        assert_eq!(dec_records, records);

        // Header-only prefix decode works without needing the record body.
        let (hdr_end, prefix_hdr) = decode_segment_header_prefix(&encoded)
            .expect("header prefix")
            .expect("complete header");
        assert_eq!(prefix_hdr, hdr);
        assert!(hdr_end < encoded.len());
        let (_, exact_prefix_hdr) = decode_segment_header_prefix(&encoded[..hdr_end])
            .expect("exact header prefix")
            .expect("complete exact header");
        assert_eq!(exact_prefix_hdr, hdr);
        // Truncated header returns Ok(None) so range callers know to fetch more bytes.
        assert_eq!(
            decode_segment_header_prefix(&encoded[..hdr_end - 1]).expect("short header"),
            None
        );

        // Zero false negatives on bloom filter for every non-empty key present.
        for rec in &records {
            if !rec.key.is_empty() {
                assert!(
                    hdr.may_match_key(&rec.key),
                    "trial {trial}: bloom false negative for key {:?}",
                    rec.key
                );
            }
        }

        // Filtered decode == naive full-scan filter across key/tag/offset combinations.
        for _ in 0..8 {
            let min_off = base_offset + (rng.range(count + 2) as u64);
            let key_filter = if rng.range(2) == 0 {
                Some(format!("trace-{:04x}", rng.range(30)).into_bytes())
            } else {
                None
            };
            let mut tag_filter = BTreeMap::new();
            if rng.range(2) == 0 {
                tag_filter.insert(
                    "service".to_string(),
                    services[rng.range(services.len())].to_string(),
                );
            }
            if rng.range(3) == 0 {
                tag_filter.insert(
                    "level".to_string(),
                    levels[rng.range(levels.len())].to_string(),
                );
            }
            let (_, got) =
                decode_segment_filtered(&encoded, min_off, key_filter.as_deref(), &tag_filter)
                    .expect("filtered decode");
            let expected: Vec<StreamRecord> = records
                .iter()
                .filter(|r| {
                    r.offset >= min_off
                        && key_filter.as_deref().is_none_or(|k| r.key == k)
                        && tag_filter
                            .iter()
                            .all(|(tk, tv)| r.tags.get(tk).is_some_and(|v| v == tv))
                })
                .cloned()
                .collect();
            assert_eq!(got, expected, "trial {trial}: filtered mismatch");
        }
    }
}

#[test]
fn high_cardinality_tag_index_degrades_safely_without_false_negatives() {
    let mut records = Vec::new();
    for i in 0..400u64 {
        let mut tags = BTreeMap::new();
        tags.insert("user_id".to_string(), format!("u_{i}"));
        records.push(StreamRecord {
            offset: i,
            ts_ns: 1000 + i,
            key: format!("k-{i}").into_bytes(),
            tags,
            payload: vec![i as u8],
        });
    }
    let (hdr, encoded) = encode_segment(&records).expect("encode high-card");
    for probe in ["u_0", "u_199", "u_399"] {
        let mut tf = BTreeMap::new();
        tf.insert("user_id".to_string(), probe.to_string());
        assert!(hdr.may_match_tags(&tf));
        let (_, matched) = decode_segment_filtered(&encoded, 0, None, &tf).expect("filter");
        assert_eq!(matched.len(), 1);
        assert_eq!(
            matched[0].tags.get("user_id").map(String::as_str),
            Some(probe)
        );
    }
}

#[test]
fn key_bloom_zero_false_negatives_and_low_false_positives() {
    let mut bloom = KeyBloom::default();
    for i in 0..500u64 {
        bloom.insert(format!("trace-{i:016x}").as_bytes());
    }
    for i in 0..500u64 {
        assert!(bloom.may_contain(format!("trace-{i:016x}").as_bytes()));
    }
    let mut false_positives = 0usize;
    for i in 500..2500u64 {
        if bloom.may_contain(format!("trace-{i:016x}").as_bytes()) {
            false_positives += 1;
        }
    }
    // 500 keys in 16,384 bits with k=4 hashes -> expected FPR ~0.015% (< 2% bound is ultra-safe).
    assert!(
        false_positives < 40,
        "unexpectedly high bloom FPR: {false_positives}/2000"
    );
}

#[test]
fn partition_manifest_fencing_offsets_groups_and_retention() {
    let mut rng = Rng::new(0xfeed_c0de);
    let mut manifest = PartitionManifest::default();
    let mut fence = 1u64;
    let mut ts = 1_000_000u64;
    let mut expected_log: Vec<Vec<u8>> = Vec::new();
    let mut group_high: BTreeMap<String, u64> = BTreeMap::new();

    for step in 0..60 {
        if rng.range(4) == 0 {
            fence += 1;
        }
        let batch_len = 1 + rng.range(8);
        let mut batch = Vec::with_capacity(batch_len);
        for _ in 0..batch_len {
            ts += 100;
            let payload = format!("step-{step}-{}", rng.next_u64()).into_bytes();
            expected_log.push(payload.clone());
            batch.push(NewStreamRecord {
                ts_ns: ts,
                key: format!("k{}", rng.range(5)).into_bytes(),
                tags: BTreeMap::new(),
                payload,
            });
        }

        // Stale fence must always be rejected without mutating manifest.
        if manifest.fence_token > 1 {
            let err = manifest
                .prepare_flush(manifest.fence_token - 1, batch.clone(), |base, f| {
                    format!("seg-{base:016x}-{f:08x}.alst")
                })
                .expect_err("stale fence must fail");
            assert!(matches!(err, StreamManifestError::StaleFence { .. }));
        }

        let prev_next = manifest.next_offset;
        let (next, _hdr, seg_bytes, offsets) = manifest
            .prepare_flush(fence, batch, |base, f| {
                format!("streams/events/p0/seg-{base:016x}-{f:08x}.alst")
            })
            .expect("flush");
        assert_eq!(offsets.len(), batch_len);
        for (i, off) in offsets.iter().enumerate() {
            assert_eq!(*off, prev_next + i as u64);
        }
        let (_, decoded) = decode_segment(&seg_bytes).expect("decode flushed seg");
        for (rec, off) in decoded.iter().zip(offsets.iter()) {
            assert_eq!(rec.offset, *off);
            assert_eq!(rec.payload, expected_log[*off as usize]);
        }
        manifest = next;
        assert_eq!(manifest.next_offset, expected_log.len() as u64);

        // Consumer group commit monotonicity & bounds check.
        let group = format!("g{}", rng.range(3));
        let candidate = rng.next_u64() % (manifest.next_offset + 1);
        let prev_g = group_high.get(&group).copied().unwrap_or(0);
        manifest = manifest
            .commit_group_offset(fence, &group, candidate)
            .expect("group commit");
        let expected_g = prev_g.max(candidate);
        group_high.insert(group.clone(), expected_g);
        assert_eq!(manifest.groups.get(&group).copied(), Some(expected_g));

        // Out-of-bounds group commit must be rejected.
        let oob = manifest
            .commit_group_offset(fence, &group, manifest.next_offset + 1)
            .expect_err("oob commit must fail");
        assert!(matches!(oob, StreamManifestError::OffsetOutOfBounds { .. }));
    }

    // Verify all segments form a strictly contiguous offset range.
    let mut cursor = 0u64;
    for seg in &manifest.segments {
        assert_eq!(seg.min_offset, cursor);
        assert_eq!(seg.max_offset - seg.min_offset + 1, seg.record_count as u64);
        cursor = seg.max_offset + 1;
    }
    assert_eq!(cursor, manifest.next_offset);

    // Retention GC drops expired leading segments but never lowers next_offset.
    let cutoff = manifest.segments[manifest.segments.len() / 2].max_ts_ns + 1;
    let saved_next = manifest.next_offset;
    let (gc_manifest, deleted_keys) = manifest
        .apply_retention(fence, cutoff)
        .expect("apply retention");
    assert!(!deleted_keys.is_empty());
    assert_eq!(gc_manifest.next_offset, saved_next);
    assert!(gc_manifest.segments.iter().all(|s| s.max_ts_ns >= cutoff));
}

#[test]
fn route_partition_is_deterministic_and_in_bounds() {
    for partitions in [1u32, 2, 4, 16, 64] {
        for i in 0..200u64 {
            let key = format!("entity-{i}").into_bytes();
            let p1 = route_partition(&key, partitions);
            let p2 = route_partition(&key, partitions);
            assert_eq!(p1, p2);
            assert!(p1 < partitions);
        }
    }
    assert_eq!(route_partition(b"anything", 0), 0);
}

#[test]
fn cluster_state_streams_and_capabilities_fail_closed() {
    let mut state = ClusterState::new();
    let spec = StreamSpec {
        name: StreamName("events".into()),
        mode: StreamMode::Durable,
        partitions: 4,
        retention_ms: DEFAULT_STREAM_RETENTION_MS,
    };
    assert_eq!(
        state.apply_mut(&Command::UpsertStream { spec: spec.clone() }),
        CommandOutcome::Ok
    );
    assert_eq!(state.streams.get(&StreamName("events".into())), Some(&spec));

    // Shrinking partitions on an existing Durable stream must be rejected.
    let shrink = StreamSpec {
        partitions: 2,
        ..spec.clone()
    };
    assert_eq!(
        state.apply_mut(&Command::UpsertStream { spec: shrink }),
        CommandOutcome::Conflict
    );

    // Capabilities validate streams fail-closed and recognize built-in `_telemetry`.
    let known = KnownResources::from_state(&state);
    assert!(known.streams.contains(&StreamName("events".into())));
    assert!(known.streams.contains(&StreamName(TELEMETRY_STREAM.into())));

    let good_caps = Capabilities {
        streams: vec![
            StreamCapability::new("events", vec![StreamOp::Produce]),
            StreamCapability::all(TELEMETRY_STREAM),
        ],
        ..Default::default()
    };
    assert!(validate_capabilities("svc:api", None, &good_caps, [], [], &known).is_empty());
    assert!(good_caps.allows_stream(&StreamName("events".into()), StreamOp::Produce));
    assert!(!good_caps.allows_stream(&StreamName("events".into()), StreamOp::Consume));

    let bad_caps = Capabilities {
        streams: vec![StreamCapability::all("missing-stream")],
        ..Default::default()
    };
    let errs = validate_capabilities("svc:api", None, &bad_caps, [], [], &known);
    assert_eq!(errs.len(), 1);
    assert!(errs[0].contains("missing-stream"));

    // Graph includes stream vertices.
    let graph = CapabilityGraph::from_state(&state);
    assert!(
        graph
            .nodes
            .iter()
            .any(|n| n.id == "stream:events" && n.kind == GraphNodeKind::Stream)
    );

    // Deleting stream clears its associated leases.
    let _ = state.apply_mut(&Command::AcquireLease {
        name: "stream/events/0".into(),
        holder: "n1".into(),
        ttl_ms: 10_000,
        now_ms: 1000,
        generation: None,
    });
    assert!(state.leases.contains_key("stream/events/0"));
    assert_eq!(
        state.apply_mut(&Command::DeleteStream {
            name: StreamName("events".into()),
        }),
        CommandOutcome::Ok
    );
    assert!(!state.streams.contains_key(&StreamName("events".into())));
    assert!(!state.leases.contains_key("stream/events/0"));
}
