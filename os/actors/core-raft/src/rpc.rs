//! Compact, zero-dependency binary RPC codec for `alakir_core::raft::RaftMsg<Command, Vec<u8>>`.
//! Fits strictly within `MAX_PEER_MSG_LEN` (960 bytes) for `NetWasmChannel` transport.

use std::collections::BTreeSet;

use alakir_core::raft::{
    AppendReq, AppendResp, LogEntry, MembershipConfig, RaftMsg, Snapshot, SnapshotReq,
    SnapshotResp, VoteReq, VoteResp,
};
use alakir_core::state::Command;
use alakir_core::types::NodeId;
use alakir_os_abi::MAX_PEER_MSG_LEN;

use crate::wal;

const MSG_VOTE_REQ: u8 = 1;
const MSG_VOTE_RESP: u8 = 2;
const MSG_APPEND_REQ: u8 = 3;
const MSG_APPEND_RESP: u8 = 4;
const MSG_SNAPSHOT_REQ: u8 = 5;
const MSG_SNAPSHOT_RESP: u8 = 6;

fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn get_u8(buf: &[u8], pos: &mut usize) -> Option<u8> {
    let v = *buf.get(*pos)?;
    *pos += 1;
    Some(v)
}

fn get_bool(buf: &[u8], pos: &mut usize) -> Option<bool> {
    match get_u8(buf, pos)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn get_u16(buf: &[u8], pos: &mut usize) -> Option<u16> {
    let end = pos.checked_add(2)?;
    let v = u16::from_le_bytes(buf.get(*pos..end)?.try_into().ok()?);
    *pos = end;
    Some(v)
}

fn get_u64(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let v = u64::from_le_bytes(buf.get(*pos..end)?.try_into().ok()?);
    *pos = end;
    Some(v)
}

pub fn encode_raft_msg(msg: &RaftMsg<Command, Vec<u8>>) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    match msg {
        RaftMsg::VoteReq(r) => {
            put_u8(&mut out, MSG_VOTE_REQ);
            put_u8(&mut out, r.pre as u8);
            put_u64(&mut out, r.term);
            put_u64(&mut out, r.candidate_id.0);
            put_u64(&mut out, r.last_log_index);
            put_u64(&mut out, r.last_log_term);
        }
        RaftMsg::VoteResp(r) => {
            put_u8(&mut out, MSG_VOTE_RESP);
            put_u8(&mut out, r.pre as u8);
            put_u64(&mut out, r.term);
            put_u8(&mut out, r.granted as u8);
        }
        RaftMsg::AppendReq(r) => {
            put_u8(&mut out, MSG_APPEND_REQ);
            put_u64(&mut out, r.term);
            put_u64(&mut out, r.leader_id.0);
            put_u64(&mut out, r.prev_log_index);
            put_u64(&mut out, r.prev_log_term);
            put_u64(&mut out, r.leader_commit);
            put_u64(&mut out, r.read_round);
            let count = u16::try_from(r.entries.len()).ok()?;
            put_u16(&mut out, count);
            let mut scratch = [0u8; MAX_PEER_MSG_LEN];
            for e in &r.entries {
                put_u64(&mut out, e.index);
                put_u64(&mut out, e.term);
                let plen = wal::encode_payload(&e.payload, &mut scratch)?;
                let plen_u16 = u16::try_from(plen).ok()?;
                put_u16(&mut out, plen_u16);
                out.extend_from_slice(&scratch[..plen]);
            }
        }
        RaftMsg::AppendResp(r) => {
            put_u8(&mut out, MSG_APPEND_RESP);
            put_u64(&mut out, r.term);
            put_u8(&mut out, r.success as u8);
            put_u64(&mut out, r.match_index);
            put_u64(&mut out, r.conflict_index);
            put_u64(&mut out, r.conflict_term);
            put_u64(&mut out, r.read_round);
        }
        RaftMsg::SnapshotReq(r) => {
            put_u8(&mut out, MSG_SNAPSHOT_REQ);
            put_u64(&mut out, r.term);
            put_u64(&mut out, r.leader_id.0);
            put_u64(&mut out, r.snapshot.last_included_index);
            put_u64(&mut out, r.snapshot.last_included_term);
            put_u16(&mut out, u16::try_from(r.snapshot.config.voters.len()).ok()?);
            for v in &r.snapshot.config.voters {
                put_u64(&mut out, v.0);
            }
            put_u16(&mut out, u16::try_from(r.snapshot.config.learners.len()).ok()?);
            for l in &r.snapshot.config.learners {
                put_u64(&mut out, l.0);
            }
            if r.snapshot.data.len() > wal::MAX_SNAPSHOT_DATA_LEN {
                return None;
            }
            put_u16(&mut out, u16::try_from(r.snapshot.data.len()).ok()?);
            out.extend_from_slice(&r.snapshot.data);
        }
        RaftMsg::SnapshotResp(r) => {
            put_u8(&mut out, MSG_SNAPSHOT_RESP);
            put_u64(&mut out, r.term);
            put_u64(&mut out, r.last_included_index);
        }
    }
    if out.len() > MAX_PEER_MSG_LEN {
        return None;
    }
    Some(out)
}

pub fn decode_raft_msg(buf: &[u8]) -> Option<RaftMsg<Command, Vec<u8>>> {
    if buf.len() > MAX_PEER_MSG_LEN {
        return None;
    }
    let mut pos = 0usize;
    let tag = get_u8(buf, &mut pos)?;
    let msg = match tag {
        MSG_VOTE_REQ => {
            let pre = get_bool(buf, &mut pos)?;
            let term = get_u64(buf, &mut pos)?;
            let candidate_id = NodeId(get_u64(buf, &mut pos)?);
            let last_log_index = get_u64(buf, &mut pos)?;
            let last_log_term = get_u64(buf, &mut pos)?;
            RaftMsg::VoteReq(VoteReq {
                pre,
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            })
        }
        MSG_VOTE_RESP => {
            let pre = get_bool(buf, &mut pos)?;
            let term = get_u64(buf, &mut pos)?;
            let granted = get_bool(buf, &mut pos)?;
            RaftMsg::VoteResp(VoteResp { pre, term, granted })
        }
        MSG_APPEND_REQ => {
            let term = get_u64(buf, &mut pos)?;
            let leader_id = NodeId(get_u64(buf, &mut pos)?);
            let prev_log_index = get_u64(buf, &mut pos)?;
            let prev_log_term = get_u64(buf, &mut pos)?;
            let leader_commit = get_u64(buf, &mut pos)?;
            let read_round = get_u64(buf, &mut pos)?;
            let count = get_u16(buf, &mut pos)? as usize;
            if count > 16 || prev_log_index.checked_add(count as u64).is_none() {
                return None;
            }
            let mut entries = Vec::with_capacity(count);
            for i in 0..count {
                let index = get_u64(buf, &mut pos)?;
                let eterm = get_u64(buf, &mut pos)?;
                if eterm == 0 || index != prev_log_index + 1 + i as u64 {
                    return None;
                }
                let plen = get_u16(buf, &mut pos)? as usize;
                let end = pos.checked_add(plen)?;
                let slice = buf.get(pos..end)?;
                pos = end;
                let payload = wal::decode_payload(slice)?;
                entries.push(LogEntry {
                    index,
                    term: eterm,
                    payload,
                });
            }
            RaftMsg::AppendReq(AppendReq {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
                read_round,
            })
        }
        MSG_APPEND_RESP => {
            let term = get_u64(buf, &mut pos)?;
            let success = get_bool(buf, &mut pos)?;
            let match_index = get_u64(buf, &mut pos)?;
            let conflict_index = get_u64(buf, &mut pos)?;
            let conflict_term = get_u64(buf, &mut pos)?;
            let read_round = get_u64(buf, &mut pos)?;
            RaftMsg::AppendResp(AppendResp {
                term,
                success,
                match_index,
                conflict_index,
                conflict_term,
                read_round,
            })
        }
        MSG_SNAPSHOT_REQ => {
            let term = get_u64(buf, &mut pos)?;
            let leader_id = NodeId(get_u64(buf, &mut pos)?);
            let last_included_index = get_u64(buf, &mut pos)?;
            let last_included_term = get_u64(buf, &mut pos)?;
            let vcount = get_u16(buf, &mut pos)? as usize;
            if vcount > 16 {
                return None;
            }
            let mut voters = BTreeSet::new();
            for _ in 0..vcount {
                voters.insert(NodeId(get_u64(buf, &mut pos)?));
            }
            let lcount = get_u16(buf, &mut pos)? as usize;
            if lcount > 16 {
                return None;
            }
            let mut learners = BTreeSet::new();
            for _ in 0..lcount {
                learners.insert(NodeId(get_u64(buf, &mut pos)?));
            }
            let dlen = get_u16(buf, &mut pos)? as usize;
            if dlen > wal::MAX_SNAPSHOT_DATA_LEN {
                return None;
            }
            let end = pos.checked_add(dlen)?;
            let data = buf.get(pos..end)?.to_vec();
            pos = end;
            RaftMsg::SnapshotReq(SnapshotReq {
                term,
                leader_id,
                snapshot: Snapshot {
                    last_included_index,
                    last_included_term,
                    config: MembershipConfig { voters, learners },
                    data,
                },
            })
        }
        MSG_SNAPSHOT_RESP => {
            let term = get_u64(buf, &mut pos)?;
            let last_included_index = get_u64(buf, &mut pos)?;
            RaftMsg::SnapshotResp(SnapshotResp {
                term,
                last_included_index,
            })
        }
        _ => return None,
    };
    (pos == buf.len()).then_some(msg)
}

#[cfg(test)]
mod tests {
    use alakir_core::raft::LogPayload;

    use super::*;

    #[test]
    fn raft_rpc_variants_roundtrip_and_strict_length() {
        let msgs = [
            RaftMsg::VoteReq(VoteReq {
                pre: true,
                term: 3,
                candidate_id: NodeId(2),
                last_log_index: 10,
                last_log_term: 2,
            }),
            RaftMsg::VoteResp(VoteResp {
                pre: false,
                term: 3,
                granted: true,
            }),
            RaftMsg::AppendReq(AppendReq {
                term: 4,
                leader_id: NodeId(1),
                prev_log_index: 1,
                prev_log_term: 1,
                entries: vec![LogEntry {
                    index: 2,
                    term: 4,
                    payload: LogPayload::Command(Command::KvCas {
                        key: "quorum".into(),
                        expected_version: Some(0),
                        value: b"live".to_vec(),
                        now_ms: 999,
                    }),
                }],
                leader_commit: 1,
                read_round: 7,
            }),
            RaftMsg::AppendResp(AppendResp {
                term: 4,
                success: true,
                match_index: 2,
                conflict_index: 0,
                conflict_term: 0,
                read_round: 7,
            }),
            RaftMsg::SnapshotReq(SnapshotReq {
                term: 5,
                leader_id: NodeId(1),
                snapshot: Snapshot {
                    last_included_index: 24,
                    last_included_term: 4,
                    config: MembershipConfig::new([NodeId(1), NodeId(2), NodeId(3)]),
                    data: b"snap-bytes".to_vec(),
                },
            }),
            RaftMsg::SnapshotResp(SnapshotResp {
                term: 5,
                last_included_index: 24,
            }),
        ];
        for m in msgs {
            let mut enc = encode_raft_msg(&m).unwrap();
            assert_eq!(decode_raft_msg(&enc), Some(m));
            enc.push(0);
            assert_eq!(decode_raft_msg(&enc), None);
        }
    }
}
