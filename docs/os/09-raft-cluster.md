# Slice 09a — 3-Node AlakirOS QEMU Raft Quorum & Leader Failover

## Goal

Connect 3 independent AlakirOS QEMU VMs into a real, replicated Raft cluster running unmodified `alakir_core::raft::RaftNode` + `ClusterState` (CAS-KV + Chubby leases) inside Ring-3 Wasm with zero EL1 kernel changes and zero new shared-memory channels.

## Architecture

```text
Node 1 (QEMU VM #1)                 Node 2 (QEMU VM #2)                 Node 3 (QEMU VM #3)
mac=52:54:a1:<base>:01              mac=52:54:a1:<base>:02              mac=52:54:a1:<base>:03
  └─ EL0 netd (:8080, :9000) ◄──TCP──► EL0 netd (:8080, :9000) ◄──TCP──► EL0 netd (:8080, :9000)
       │  NetWasmChannel (TAG_IN_CLUSTER_CFG, TAG_IN_PEER_MSG, status=0 SendPeer)
       ▼
     EL0 wasm-sys ──► CoreRaft Wasm actor (alakir-core::raft + ClusterState)
       │  WasmBlkChannel (LBAs 8..72)
       ▼
     EL0 blkd ──► raw 4 KiB VirtIO-Blk WAL (node{1,2,3}.img)
```

## Key Design Decisions

1. **Zero EL1 / DTB Bloat:** Cluster node identity `(node_id, cluster_size, peer_base_port)` is encoded in the locally-administered MAC `52:54:a1:<base_hi>:<base_lo>:<node_id>`. Default QEMU MAC (`52:54:00:12:34:56`) stays in 1-node mode (100% Slice 01..08 compatible).
2. **Strict Raft §5 Durability Ordering:** `CoreRaftActor` buffers `RaftEffect::Send` into `pending_sends` and ONLY emits `ActorCmd::SendPeer` after `pending_writes` AND `BlockFlushDone { ok: true }` finish on `blkd`.
3. **Actor Capability Isolation:** Only `ActorId::CoreRaft` is permitted to emit `ActorCmd::SendPeer`; `ActorId::Counter` is aborted with `BadCmd` if it tries. Outbound peer CQEs (`status == 0`) strictly preserve reserved `net_cq` headroom for active HTTP requests (dropping excess peer RPCs cleanly since Raft retries on the next 50 ms tick).
4. **TCP Framing Ready for Slice 09b (`tlsd`):** Framed TCP streams (`[b'A', b'R', from_node:u8, len:u16, payload]`) over `xarxa` `tcp-socket-count-16` directly prepare the stream transport for Ring-3 `rustls` mTLS termination in Slice 09b.

## Verification (`os/scripts/test-qemu-cluster.sh`)

1. Boots 3 independent AlakirOS QEMU VMs on 3 raw 1 MiB disks (`node1.img`, `node2.img`, `node3.img`).
2. Verifies 3-node leader election (exactly 1 Leader, 2 Followers agreeing on `term=1` and `leader`).
3. Proposes `POST /raft/kv/quorum/live?cas=0` and Chubby `POST /raft/lease/acquire/lock/w1/60000/1` on Leader; verifies followers reject writes (`503`) and replicate `kv=1 leases=1`.
4. **`SIGKILL`s the Leader VM** and verifies the 2 survivors elect a new Leader at `term=2`, serve linearizable `GET /raft/kv/quorum` (`live`) + `GET /raft/lease/lock` (`fence=1`), and commit new writes (`after=failover`) on 2/3 quorum.
5. **Restarts the killed old Leader VM** against its persisted disk and verifies it rejoins as Follower at `term=2` and catches up to `kv=2 leases=1`.
