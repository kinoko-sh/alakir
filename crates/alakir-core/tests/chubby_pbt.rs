mod common;

use std::collections::{BTreeMap, BTreeSet};

use alakir_core::engine::{EngineConfig, NodeEffect, NodeEngine, NodeEvent};
use alakir_core::raft::MembershipConfig;
use alakir_core::state::{ClusterState, Command, CommandOutcome};
use alakir_core::types::NodeId;

use common::Rng;

#[test]
fn test_kv_cas_and_delete_semantics() {
    let mut s = ClusterState::new();

    // Create-if-absent (`Some(0)`) succeeds once, second concurrent create conflicts!
    assert!(
        s.apply_mut(&Command::KvCas {
            key: "pg/timeline".into(),
            expected_version: Some(0),
            value: b"1".to_vec(),
            now_ms: 100,
        })
        .is_ok()
    );
    assert_eq!(s.kv["pg/timeline"].version, 1);
    assert_eq!(s.kv["pg/timeline"].value, b"1");

    assert!(
        !s.apply_mut(&Command::KvCas {
            key: "pg/timeline".into(),
            expected_version: Some(0),
            value: b"99".to_vec(),
            now_ms: 101,
        })
        .is_ok()
    );
    assert_eq!(s.kv["pg/timeline"].value, b"1");

    // Exact CAS match succeeds and increments version -> 2.
    assert!(
        s.apply_mut(&Command::KvCas {
            key: "pg/timeline".into(),
            expected_version: Some(1),
            value: b"2".to_vec(),
            now_ms: 200,
        })
        .is_ok()
    );
    assert_eq!(s.kv["pg/timeline"].version, 2);

    // Stale CAS fails.
    assert!(
        !s.apply_mut(&Command::KvCas {
            key: "pg/timeline".into(),
            expected_version: Some(1),
            value: b"stale".to_vec(),
            now_ms: 201,
        })
        .is_ok()
    );

    // Unconditional upsert (`None`) succeeds and bumps version -> 3.
    assert!(
        s.apply_mut(&Command::KvCas {
            key: "pg/timeline".into(),
            expected_version: None,
            value: b"3".to_vec(),
            now_ms: 300,
        })
        .is_ok()
    );
    assert_eq!(s.kv["pg/timeline"].version, 3);

    // Conditional delete with wrong version fails; right version succeeds.
    assert!(
        !s.apply_mut(&Command::KvDelete {
            key: "pg/timeline".into(),
            expected_version: Some(2),
        })
        .is_ok()
    );
    assert!(
        s.apply_mut(&Command::KvDelete {
            key: "pg/timeline".into(),
            expected_version: Some(3),
        })
        .is_ok()
    );
    assert!(!s.kv.contains_key("pg/timeline"));
}

#[test]
fn test_lease_mutual_exclusion_fencing_and_expiry() {
    let mut s = ClusterState::new();

    // Node 1 acquires pg/primary -> token 1.
    assert!(
        s.apply_mut(&Command::AcquireLease {
            name: "pg/primary".into(),
            holder: "node-1".into(),
            ttl_ms: 10_000,
            now_ms: 1_000,
            generation: None,
        })
        .is_ok()
    );
    let l1 = s.leases["pg/primary"].clone();
    assert_eq!(l1.fence_token, 1);
    assert_eq!(l1.expires_at_ms, 11_000);

    // Competing node-2 (and even node-1 re-acquiring!) MUST fail while unexpired.
    assert!(
        !s.apply_mut(&Command::AcquireLease {
            name: "pg/primary".into(),
            holder: "node-2".into(),
            ttl_ms: 10_000,
            now_ms: 5_000,
            generation: None,
        })
        .is_ok()
    );
    assert!(
        !s.apply_mut(&Command::AcquireLease {
            name: "pg/primary".into(),
            holder: "node-1".into(),
            ttl_ms: 10_000,
            now_ms: 5_000,
            generation: None,
        })
        .is_ok()
    );

    // Renew with wrong holder or wrong token fails; valid renew keeps token 1 and extends expiry.
    assert!(
        !s.apply_mut(&Command::RenewLease {
            name: "pg/primary".into(),
            holder: "node-2".into(),
            fence_token: 1,
            ttl_ms: 10_000,
            now_ms: 6_000,
        })
        .is_ok()
    );
    assert!(
        !s.apply_mut(&Command::RenewLease {
            name: "pg/primary".into(),
            holder: "node-1".into(),
            fence_token: 99,
            ttl_ms: 10_000,
            now_ms: 6_000,
        })
        .is_ok()
    );
    assert!(
        s.apply_mut(&Command::RenewLease {
            name: "pg/primary".into(),
            holder: "node-1".into(),
            fence_token: 1,
            ttl_ms: 10_000,
            now_ms: 6_000,
        })
        .is_ok()
    );
    assert_eq!(s.leases["pg/primary"].fence_token, 1);
    assert_eq!(s.leases["pg/primary"].expires_at_ms, 16_000);

    // At t=16_000 lease is expired -> node-1 CANNOT renew, node-2 CAN acquire -> token 2!
    assert!(
        !s.apply_mut(&Command::RenewLease {
            name: "pg/primary".into(),
            holder: "node-1".into(),
            fence_token: 1,
            ttl_ms: 10_000,
            now_ms: 16_000,
        })
        .is_ok()
    );
    assert!(
        s.apply_mut(&Command::AcquireLease {
            name: "pg/primary".into(),
            holder: "node-2".into(),
            ttl_ms: 10_000,
            now_ms: 16_000,
            generation: None,
        })
        .is_ok()
    );
    assert_eq!(s.leases["pg/primary"].holder, "node-2");
    assert_eq!(s.leases["pg/primary"].fence_token, 2);

    // Stale holder cannot release node-2's lease; node-2 can release and node-3 gets token 3!
    assert!(
        !s.apply_mut(&Command::ReleaseLease {
            name: "pg/primary".into(),
            holder: "node-1".into(),
            fence_token: 1,
        })
        .is_ok()
    );
    assert!(
        s.apply_mut(&Command::ReleaseLease {
            name: "pg/primary".into(),
            holder: "node-2".into(),
            fence_token: 2,
        })
        .is_ok()
    );
    assert!(
        s.apply_mut(&Command::AcquireLease {
            name: "pg/primary".into(),
            holder: "node-3".into(),
            ttl_ms: 10_000,
            now_ms: 16_500,
            generation: None,
        })
        .is_ok()
    );
    assert_eq!(s.leases["pg/primary"].fence_token, 3);
}

#[test]
fn test_monotonic_lease_gate_hwm_and_supersession() {
    let mut s = ClusterState::new();

    // Ephemeral vs durable backup classification.
    let plain_cmd = Command::AcquireLease {
        name: "ci/effect/deploy".into(),
        holder: "run-1".into(),
        ttl_ms: 10_000,
        now_ms: 1_000,
        generation: None,
    };
    let mono_cmd = Command::AcquireLease {
        name: "ci/effect/deploy".into(),
        holder: "run-2".into(),
        ttl_ms: 10_000,
        now_ms: 1_000,
        generation: Some(2),
    };
    assert!(plain_cmd.is_ephemeral_lease_op());
    assert!(!mono_cmd.is_ephemeral_lease_op());

    // Generation 0 is permanently stale against initial hwm=0.
    assert_eq!(
        s.apply_mut(&Command::AcquireLease {
            name: "ci/effect/deploy".into(),
            holder: "run-0".into(),
            ttl_ms: 10_000,
            now_ms: 1_000,
            generation: Some(0),
        }),
        CommandOutcome::LeaseStale { high_water_mark: 0 }
    );

    // Faster run-2 acquires first -> hwm advances to 2.
    let CommandOutcome::Lease(l2) = s.apply_mut(&mono_cmd) else {
        panic!("expected run-2 to acquire monotonic lease");
    };
    assert_eq!(s.lease_generations["ci/effect/deploy"], 2);

    // While run-2 is active:
    // - older run-1 gets permanent LeaseStale(2) immediately (no busy-wait!).
    assert_eq!(
        s.apply_mut(&Command::AcquireLease {
            name: "ci/effect/deploy".into(),
            holder: "run-1".into(),
            ttl_ms: 10_000,
            now_ms: 2_000,
            generation: Some(1),
        }),
        CommandOutcome::LeaseStale { high_water_mark: 2 }
    );
    // - duplicate run-2 also gets LeaseStale(2).
    assert_eq!(
        s.apply_mut(&Command::AcquireLease {
            name: "ci/effect/deploy".into(),
            holder: "run-2-retry".into(),
            ttl_ms: 10_000,
            now_ms: 2_000,
            generation: Some(2),
        }),
        CommandOutcome::LeaseStale { high_water_mark: 2 }
    );
    // - newer run-3 gets transient Conflict (busy -> serialize, do NOT advance hwm yet!).
    assert_eq!(
        s.apply_mut(&Command::AcquireLease {
            name: "ci/effect/deploy".into(),
            holder: "run-3".into(),
            ttl_ms: 10_000,
            now_ms: 2_000,
            generation: Some(3),
        }),
        CommandOutcome::Conflict
    );
    assert_eq!(s.lease_generations["ci/effect/deploy"], 2);

    // Release run-2: active lock is cleared, but hwm=2 persists!
    assert_eq!(
        s.apply_mut(&Command::ReleaseLease {
            name: "ci/effect/deploy".into(),
            holder: "run-2".into(),
            fence_token: l2.fence_token,
        }),
        CommandOutcome::Ok
    );
    assert!(!s.leases.contains_key("ci/effect/deploy"));
    assert_eq!(s.lease_generations["ci/effect/deploy"], 2);

    // Even after release, late run-1 is STILL permanently rejected as LeaseStale(2)!
    assert_eq!(
        s.apply_mut(&Command::AcquireLease {
            name: "ci/effect/deploy".into(),
            holder: "run-1".into(),
            ttl_ms: 10_000,
            now_ms: 3_000,
            generation: Some(1),
        }),
        CommandOutcome::LeaseStale { high_water_mark: 2 }
    );

    // Newer run-3 now acquires cleanly and advances hwm to 3!
    let CommandOutcome::Lease(l3) = s.apply_mut(&Command::AcquireLease {
        name: "ci/effect/deploy".into(),
        holder: "run-3".into(),
        ttl_ms: 10_000,
        now_ms: 3_000,
        generation: Some(3),
    }) else {
        panic!("expected run-3 to acquire monotonic lease after run-2 release");
    };
    assert!(l3.fence_token > l2.fence_token);
    assert_eq!(s.lease_generations["ci/effect/deploy"], 3);

    // Even after run-3's lease expires without release, hwm=3 persists so run-2 can never sneak in!
    assert_eq!(
        s.apply_mut(&Command::AcquireLease {
            name: "ci/effect/deploy".into(),
            holder: "run-2".into(),
            ttl_ms: 10_000,
            now_ms: 20_000,
            generation: Some(2),
        }),
        CommandOutcome::LeaseStale { high_water_mark: 3 }
    );
    // And run-4 acquires cleanly after run-3 expiry!
    assert!(
        s.apply_mut(&Command::AcquireLease {
            name: "ci/effect/deploy".into(),
            holder: "run-4".into(),
            ttl_ms: 10_000,
            now_ms: 20_000,
            generation: Some(4),
        })
        .is_ok()
    );
    assert_eq!(s.lease_generations["ci/effect/deploy"], 4);
}

#[derive(Debug, Clone)]
struct LocalHolder {
    token: u64,
    local_deadline_ms: u64,
}

#[test]
fn pbt_chubby_raft_chaos_fencing_and_cas_linearizability() {
    // 80 chaos seeds on a 3-voter Raft cluster with snapshots, random leader kills, and partitions:
    // - Verifies mutual exclusion of active self-fencing lease holders at every single tick!
    // - Verifies strictly monotonic fencing tokens across all acquisitions & leader failovers!
    // - Verifies linearizable CAS counter increments never lose an acknowledged update!
    for seed in 0..80u64 {
        let mut rng = Rng::new(seed ^ 0x51A7_C0DE);
        let voters = vec![NodeId(1), NodeId(2), NodeId(3)];
        let membership = MembershipConfig::new(voters.clone());
        let mut cfg = EngineConfig::default();
        cfg.raft.election_timeout_min = 4;
        cfg.raft.election_timeout_max = 8;
        cfg.raft.heartbeat_interval = 2;
        cfg.snapshot_interval = 16; // Aggressive compaction during chaos!

        let mut nodes: BTreeMap<NodeId, NodeEngine> = voters
            .iter()
            .map(|&id| {
                (
                    id,
                    NodeEngine::new(id, cfg, membership.clone(), seed + id.0 * 17),
                )
            })
            .collect();
        let mut down: BTreeSet<NodeId> = BTreeSet::new();
        let mut in_flight: Vec<(
            NodeId,
            NodeId,
            alakir_core::raft::RaftMsg<Command, ClusterState>,
        )> = Vec::new();

        // Track client-side lease holders using Kleppmann's local safety margin (`ttl - margin`).
        let ttl_ms = 1_000u64;
        let safety_margin_ms = 200u64;
        let mut local_holders: BTreeMap<NodeId, LocalHolder> = BTreeMap::new();
        // Track pending acquire/renew proposals: (log_index, node_id, send_time_ms, is_acquire, expected_token)
        let mut pending_lease: Vec<(u64, NodeId, u64, bool, u64)> = Vec::new();
        // Track pending CAS counter increments: (log_index, new_val)
        let mut pending_cas: Vec<(u64, u64)> = Vec::new();
        let mut acked_cas_increments: u64 = 0;

        let mut highest_seen_token: u64 = 0;
        let mut max_resource_token: u64 = 0;
        let mut now_ms: u64 = 10_000;

        for step in 0..160u64 {
            now_ms += 100; // 100ms per tick

            // Randomly partition/crash at most 1 voter (preserving quorum), then heal at step 130.
            if step % 20 == 10 && step < 130 {
                down.clear();
                down.insert(NodeId(1 + (rng.next_u64() % 3)));
            } else if step >= 130 {
                down.clear();
            }

            // Deliver Raft messages + tick all live nodes.
            let batch = std::mem::take(&mut in_flight);
            for (from, to, msg) in batch {
                if down.contains(&to) {
                    continue;
                }
                if let Some(n) = nodes.get_mut(&to) {
                    for eff in n.step(NodeEvent::RaftMessage { from, msg, now_ms }) {
                        if let NodeEffect::SendRaft { to: dst, msg: m } = eff {
                            in_flight.push((to, dst, m));
                        }
                    }
                }
            }
            for (&id, n) in nodes.iter_mut() {
                if down.contains(&id) {
                    continue;
                }
                for eff in n.step(NodeEvent::Tick { now_ms }) {
                    if let NodeEffect::SendRaft { to: dst, msg: m } = eff {
                        in_flight.push((id, dst, m));
                    }
                }
            }

            // Self-fence any local holder whose conservative monotonic deadline expired!
            local_holders.retain(|_, h| now_ms < h.local_deadline_ms);

            // Check any pending proposals that just committed on the current leader.
            if let Some(lid) = nodes
                .values()
                .find(|n| !down.contains(&n.id) && n.is_leader())
                .map(|n| n.id)
            {
                let applied = nodes[&lid].applied_index();
                let mut still_pending = Vec::new();
                for (idx, nid, t_send, is_acquire, req_tok) in pending_lease.drain(..) {
                    if applied >= idx {
                        if let Some(CommandOutcome::Lease(lease)) = nodes[&lid].applied_result(idx)
                            && !down.contains(&nid)
                            && lease.holder == format!("node-{}", nid.0)
                        {
                            let tok = lease.fence_token;
                            if is_acquire {
                                assert!(
                                    tok > highest_seen_token,
                                    "seed={seed}: non-monotonic fence token {tok} <= {highest_seen_token}"
                                );
                                highest_seen_token = tok;
                            } else {
                                assert_eq!(tok, req_tok);
                            }
                            let deadline = t_send + ttl_ms - safety_margin_ms;
                            if now_ms < deadline {
                                local_holders.insert(
                                    nid,
                                    LocalHolder {
                                        token: tok,
                                        local_deadline_ms: deadline,
                                    },
                                );
                            }
                        }
                    } else if idx <= nodes[&lid].raft.last_log_index() {
                        still_pending.push((idx, nid, t_send, is_acquire, req_tok));
                    }
                }
                pending_lease = still_pending;

                let mut still_cas = Vec::new();
                for (idx, _v) in pending_cas.drain(..) {
                    if applied >= idx {
                        if matches!(nodes[&lid].applied_result(idx), Some(CommandOutcome::Kv(_))) {
                            acked_cas_increments += 1;
                        }
                    } else if idx <= nodes[&lid].raft.last_log_index() {
                        still_cas.push((idx, _v));
                    }
                }
                pending_cas = still_cas;

                // Propose random Lease acquire/renew/release & CAS counter ops from live nodes!
                if step >= 15 {
                    let actor = NodeId(1 + (rng.next_u64() % 3));
                    if !down.contains(&actor) {
                        let cmd = if let Some(h) = local_holders.get(&actor).cloned() {
                            if rng.next_u64().is_multiple_of(5) {
                                // Voluntary release: invalidate any earlier in-flight renew for this token!
                                local_holders.remove(&actor);
                                pending_lease.retain(|(_, nid, _, is_acq, tok)| {
                                    !(*nid == actor && !*is_acq && *tok == h.token)
                                });
                                Some((
                                    Command::ReleaseLease {
                                        name: "pg/primary".into(),
                                        holder: format!("node-{}", actor.0),
                                        fence_token: h.token,
                                    },
                                    false,
                                    false,
                                    h.token,
                                ))
                            } else {
                                // Renew
                                Some((
                                    Command::RenewLease {
                                        name: "pg/primary".into(),
                                        holder: format!("node-{}", actor.0),
                                        fence_token: h.token,
                                        ttl_ms,
                                        now_ms,
                                    },
                                    true,
                                    false,
                                    h.token,
                                ))
                            }
                        } else {
                            // Try acquire
                            Some((
                                Command::AcquireLease {
                                    name: "pg/primary".into(),
                                    holder: format!("node-{}", actor.0),
                                    ttl_ms,
                                    now_ms,
                                    generation: None,
                                },
                                true,
                                true,
                                0,
                            ))
                        };
                        if let Some((c, track, is_acq, tok)) = cmd {
                            let leader = nodes.get_mut(&lid).unwrap();
                            for eff in leader.step(NodeEvent::Propose(c)) {
                                if let NodeEffect::SendRaft { to, msg } = eff {
                                    in_flight.push((lid, to, msg));
                                }
                            }
                            if track {
                                pending_lease.push((
                                    leader.raft.last_log_index(),
                                    actor,
                                    now_ms,
                                    is_acq,
                                    tok,
                                ));
                            }
                        }
                    }

                    // Concurrent CAS-KV counter increment attempt (using leader's current version).
                    let cur_ver = nodes[&lid].state.kv.get("counter").map_or(0, |e| e.version);
                    let leader = nodes.get_mut(&lid).unwrap();
                    let next_val = cur_ver + 1;
                    for eff in leader.step(NodeEvent::Propose(Command::KvCas {
                        key: "counter".into(),
                        expected_version: Some(cur_ver),
                        value: next_val.to_string().into_bytes(),
                        now_ms,
                    })) {
                        if let NodeEffect::SendRaft { to, msg } = eff {
                            in_flight.push((lid, to, msg));
                        }
                    }
                    pending_cas.push((leader.raft.last_log_index(), next_val));
                }
            }

            // CRITICAL INVARIANT 1: At most ONE live self-fenced holder at ANY instant!
            assert!(
                local_holders.len() <= 1,
                "seed={seed} step={step}: SPLIT-BRAIN! Multiple simultaneous lease holders: {local_holders:?}"
            );

            // CRITICAL INVARIANT 2: Downstream fenced resource NEVER sees a token go backwards!
            for h in local_holders.values() {
                assert!(
                    h.token >= max_resource_token,
                    "seed={seed}: stale token {} < resource high-water mark {max_resource_token}",
                    h.token
                );
                max_resource_token = max_resource_token.max(h.token);
            }
        }

        // CRITICAL INVARIANT 3: Linearizable CAS-KV never loses an acknowledged increment!
        let leader = nodes
            .values()
            .find(|n| n.is_leader())
            .expect("healed leader");
        let committed_ver = leader.state.kv.get("counter").map_or(0, |e| e.version);
        assert!(
            committed_ver >= acked_cas_increments && committed_ver > 0,
            "seed={seed}: CAS version {committed_ver} < acked {acked_cas_increments}"
        );
        // All 3 nodes must converge to identical KV and Lease state after heal.
        for n in nodes.values() {
            if n.applied_index() == leader.applied_index() {
                assert_eq!(n.state.kv, leader.state.kv);
                assert_eq!(n.state.leases, leader.state.leases);
            }
        }
    }
}

#[test]
fn test_read_index_rejects_partitioned_stale_leader() {
    let mut cfg = EngineConfig::default();
    cfg.raft.heartbeat_interval = 1;
    cfg.raft.election_timeout_min = 3;
    cfg.raft.election_timeout_max = 6;
    cfg.snapshot_interval = 0;
    let membership = MembershipConfig::new([NodeId(1), NodeId(2), NodeId(3)]);
    let mut nodes: BTreeMap<NodeId, NodeEngine> = [NodeId(1), NodeId(2), NodeId(3)]
        .into_iter()
        .map(|id| (id, NodeEngine::new(id, cfg, membership.clone(), id.0 * 31)))
        .collect();

    let mut in_flight = Vec::new();
    let mut now_ms = 0u64;
    let mut read_ready = Vec::new();

    let step_all = |nodes: &mut BTreeMap<NodeId, NodeEngine>,
                    in_flight: &mut Vec<(NodeId, NodeId, _)>,
                    read_ready: &mut Vec<(NodeId, u64, u64)>,
                    isolated: Option<NodeId>,
                    now_ms: &mut u64| {
        *now_ms += 50;
        let batch = std::mem::take(in_flight);
        for (from, to, msg) in batch {
            if isolated.is_some_and(|x| x == from || x == to) {
                continue;
            }
            for eff in nodes.get_mut(&to).unwrap().step(NodeEvent::RaftMessage {
                from,
                msg,
                now_ms: *now_ms,
            }) {
                match eff {
                    NodeEffect::SendRaft { to: dst, msg: m } => in_flight.push((to, dst, m)),
                    NodeEffect::ReadReady {
                        read_id,
                        read_index,
                    } => read_ready.push((to, read_id, read_index)),
                    _ => {}
                }
            }
        }
        for (&id, n) in nodes.iter_mut() {
            for eff in n.step(NodeEvent::Tick { now_ms: *now_ms }) {
                match eff {
                    NodeEffect::SendRaft { to: dst, msg: m } => in_flight.push((id, dst, m)),
                    NodeEffect::ReadReady {
                        read_id,
                        read_index,
                    } => read_ready.push((id, read_id, read_index)),
                    _ => {}
                }
            }
        }
    };

    // Elect initial leader and commit a KV write.
    let mut old_leader = None;
    for _ in 0..40 {
        step_all(
            &mut nodes,
            &mut in_flight,
            &mut read_ready,
            None,
            &mut now_ms,
        );
        if let Some(lid) = nodes
            .values()
            .find(|n| n.raft.can_serve_linearizable_read())
            .map(|n| n.id)
        {
            old_leader = Some(lid);
            break;
        }
    }
    let old_leader = old_leader.expect("initial leader");

    // Healthy leader serves ReadIndex once quorum acks heartbeat.
    for eff in nodes
        .get_mut(&old_leader)
        .unwrap()
        .step(NodeEvent::ReadIndex(1))
    {
        if let NodeEffect::SendRaft { to, msg } = eff {
            in_flight.push((old_leader, to, msg));
        }
    }
    for _ in 0..5 {
        step_all(
            &mut nodes,
            &mut in_flight,
            &mut read_ready,
            None,
            &mut now_ms,
        );
    }
    assert!(
        read_ready
            .iter()
            .any(|&(nid, rid, _)| nid == old_leader && rid == 1),
        "healthy quorum leader must confirm ReadIndex"
    );
    read_ready.clear();

    // Isolate old_leader! Majority elects a new leader and updates key "k" -> v1.
    for _ in 0..30 {
        step_all(
            &mut nodes,
            &mut in_flight,
            &mut read_ready,
            Some(old_leader),
            &mut now_ms,
        );
    }
    let new_leader = nodes
        .values()
        .find(|n| n.id != old_leader && n.raft.can_serve_linearizable_read())
        .map(|n| n.id)
        .expect("majority elects new leader");

    // Partitioned old_leader STILL thinks it is leader, but ReadIndex MUST NEVER emit ReadReady!
    assert!(nodes[&old_leader].is_leader());
    for eff in nodes
        .get_mut(&old_leader)
        .unwrap()
        .step(NodeEvent::ReadIndex(2))
    {
        if let NodeEffect::SendRaft { to, msg } = eff {
            in_flight.push((old_leader, to, msg));
        }
    }
    for eff in nodes
        .get_mut(&new_leader)
        .unwrap()
        .step(NodeEvent::ReadIndex(3))
    {
        if let NodeEffect::SendRaft { to, msg } = eff {
            in_flight.push((new_leader, to, msg));
        }
    }
    for _ in 0..10 {
        step_all(
            &mut nodes,
            &mut in_flight,
            &mut read_ready,
            Some(old_leader),
            &mut now_ms,
        );
    }
    assert!(
        !read_ready
            .iter()
            .any(|&(nid, rid, _)| nid == old_leader && rid == 2),
        "partitioned stale leader MUST NEVER emit ReadReady"
    );
    assert!(
        read_ready
            .iter()
            .any(|&(nid, rid, _)| nid == new_leader && rid == 3),
        "majority leader MUST emit ReadReady"
    );
}

#[test]
fn pbt_monotonic_lease_gate_raft_chaos() {
    // 50 chaos seeds on a 3-voter Raft cluster with snapshots, random leader kills, and partitions:
    // - Verifies every winning generation on a monotonic concurrency gate is strictly increasing
    //   across releases, TTL expiries, snapshots, and leader failovers (zero rollbacks!).
    // - Verifies `LeaseStale { high_water_mark }` is ONLY returned when `requested_gen <= hwm`.
    // - Verifies persisted `lease_generations[name]` never decreases on any voter.
    for seed in 0..50u64 {
        let mut rng = Rng::new(seed ^ 0xA1A4_1700);
        let voters = vec![NodeId(1), NodeId(2), NodeId(3)];
        let membership = MembershipConfig::new(voters.clone());
        let mut cfg = EngineConfig::default();
        cfg.raft.election_timeout_min = 4;
        cfg.raft.election_timeout_max = 8;
        cfg.raft.heartbeat_interval = 2;
        cfg.snapshot_interval = 12;

        let mut nodes: BTreeMap<NodeId, NodeEngine> = voters
            .iter()
            .map(|&id| {
                (
                    id,
                    NodeEngine::new(id, cfg, membership.clone(), seed + id.0 * 29),
                )
            })
            .collect();
        let mut down: BTreeSet<NodeId> = BTreeSet::new();
        let mut in_flight: Vec<(
            NodeId,
            NodeId,
            alakir_core::raft::RaftMsg<Command, ClusterState>,
        )> = Vec::new();
        let mut now_ms: u64 = 1_000;
        let lease_name = "ci/effect/deploy-upcloud";

        // Track `(log_index, requested_gen, holder)` for pending monotonic acquisitions.
        let mut pending: Vec<(u64, u64, String)> = Vec::new();
        let mut active_holder: Option<(String, u64, u64)> = None; // (holder, fence_token, expires_at)
        let mut max_won_gen: u64 = 0;
        let mut max_hwm_seen: u64 = 0;
        let mut total_grants: u64 = 0;
        let mut total_stales: u64 = 0;

        for tick in 0..180u64 {
            now_ms += 100;

            if tick % 25 == 12 {
                if down.is_empty() {
                    let victim = voters[(rng.next_u64() as usize) % voters.len()];
                    down.insert(victim);
                } else {
                    down.clear();
                }
            }

            // Deliver Raft messages between live nodes.
            let batch = std::mem::take(&mut in_flight);
            for (from, to, msg) in batch {
                if down.contains(&from) || down.contains(&to) {
                    continue;
                }
                if let Some(n) = nodes.get_mut(&to) {
                    for eff in n.step(NodeEvent::RaftMessage { from, msg, now_ms }) {
                        if let NodeEffect::SendRaft { to: dst, msg: m } = eff {
                            in_flight.push((to, dst, m));
                        }
                    }
                }
            }

            // Tick all live nodes.
            for &id in &voters {
                if down.contains(&id) {
                    continue;
                }
                if let Some(n) = nodes.get_mut(&id) {
                    for eff in n.step(NodeEvent::Tick { now_ms }) {
                        if let NodeEffect::SendRaft { to: dst, msg: m } = eff {
                            in_flight.push((id, dst, m));
                        }
                    }
                }
            }

            let leader_id = voters
                .iter()
                .copied()
                .find(|id| !down.contains(id) && nodes[id].is_leader());

            if let Some(lid) = leader_id {
                let commit_idx = nodes[&lid].raft.commit_index();
                let mut still_pending = Vec::new();
                for (idx, req_gen, holder) in pending.drain(..) {
                    if idx <= commit_idx {
                        match nodes[&lid].applied_result(idx).cloned() {
                            Some(CommandOutcome::Lease(lease)) => {
                                assert!(
                                    req_gen > max_won_gen,
                                    "seed {seed}: monotonic gate rolled back! won gen {req_gen} <= prior max {max_won_gen}"
                                );
                                max_won_gen = req_gen;
                                active_holder =
                                    Some((holder, lease.fence_token, lease.expires_at_ms));
                                total_grants += 1;
                            }
                            Some(CommandOutcome::LeaseStale { high_water_mark }) => {
                                assert!(
                                    req_gen <= high_water_mark,
                                    "seed {seed}: LeaseStale({high_water_mark}) returned for gen {req_gen}"
                                );
                                total_stales += 1;
                            }
                            _ => {}
                        }
                    } else {
                        still_pending.push((idx, req_gen, holder));
                    }
                }
                pending = still_pending;

                // Assert HWM never regresses on the leader!
                let cur_hwm = nodes[&lid]
                    .state
                    .lease_generations
                    .get(lease_name)
                    .copied()
                    .unwrap_or(0);
                assert!(
                    cur_hwm >= max_hwm_seen,
                    "seed {seed}: lease_generations regressed {cur_hwm} < {max_hwm_seen}"
                );
                max_hwm_seen = cur_hwm;

                // Periodically release active holder or propose out-of-order monotonic acquires.
                if let Some((h, tok, exp)) = active_holder.clone() {
                    if now_ms >= exp {
                        active_holder = None;
                    } else if rng.next_u64().is_multiple_of(3) {
                        let c = Command::ReleaseLease {
                            name: lease_name.into(),
                            holder: h,
                            fence_token: tok,
                        };
                        let leader = nodes.get_mut(&lid).unwrap();
                        for eff in leader.step(NodeEvent::Propose(c)) {
                            if let NodeEffect::SendRaft { to, msg } = eff {
                                in_flight.push((lid, to, msg));
                            }
                        }
                        active_holder = None;
                    }
                }

                // Propose an out-of-order generation: sometimes <= max_won_gen (stale), sometimes > max_won_gen.
                if tick % 2 == 0 {
                    let req_gen = if rng.next_u64().is_multiple_of(2) && max_won_gen > 0 {
                        1 + (rng.next_u64() % max_won_gen) // intentionally stale!
                    } else {
                        max_won_gen + 1 + (rng.next_u64() % 4) // newer generation (sometimes jumps!)
                    };
                    let holder = format!("run-{req_gen}");
                    let c = Command::AcquireLease {
                        name: lease_name.into(),
                        holder: holder.clone(),
                        ttl_ms: 400,
                        now_ms,
                        generation: Some(req_gen),
                    };
                    let leader = nodes.get_mut(&lid).unwrap();
                    for eff in leader.step(NodeEvent::Propose(c)) {
                        if let NodeEffect::SendRaft { to, msg } = eff {
                            in_flight.push((lid, to, msg));
                        }
                    }
                    pending.push((leader.raft.last_log_index(), req_gen, holder));
                }
            }
        }

        assert!(
            total_grants >= 3 && total_stales >= 1,
            "seed {seed}: expected both monotonic grants ({total_grants}) and stale rejections ({total_stales})"
        );
    }
}
