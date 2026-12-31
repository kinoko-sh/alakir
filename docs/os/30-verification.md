# AlakirOS implementation and verification

[Start with the verification map](../../os/formal/README.md) to find the current question and its parent goal.

Work in small changes. For each guarantee, name the assumptions it consumes,
the production code it covers, and a change that should break the check.
Record the evidence in [PROPERTIES.md](../../PROPERTIES.md#17-alakiros-aarch64-el1el0-microkernel-oscrates).
Keep safety and progress separate. A missing dependency can stop progress
while safety still holds.

## First check — block endpoint badges

Run from the repository root with Verus on PATH (tested with
`0.2026.12.20.7c69201`).

```sh
verus --no-cheating --no-external-by-default --crate-type lib os/formal/block_endpoint.rs
(cd os && cargo check --locked --release -p alakir-kernel -p alakir-supervisor -p alakir-blkd -p alakir-wasm-sys)
```

The [proof](../../os/formal/block_endpoint.rs) imports the production badge
constants and [selection function](../../os/crates/alakir-kernel/src/proc/ipc/endpoint.rs).
Verus checks the Rust source. The target build erases the contract.

| Assumptions | Guarantee |
|---|---|
| Any arguments to the selection function | A send-only source keeps its badge. A receive-capable source selects the request exactly when it fits the inclusive limit. |
| Both grants use the receive-capable block endpoint and the declared client and system badges | Both selections succeed. The two badges are nonzero, disjoint and below the notification marker. |

Try changing `WASM_BLK_BADGE` from 2 to 1 in an isolated copy. The disjointness
check must fail. Badge separation is local to this receiver. Different
receivers can reuse bits, and peers may intentionally share a wakeup bit.

The proof does not check the supervisor's call sites, slot installation,
IPC delivery, DMA or the driver's authorization decision. The existing
[boot sequence](../../os/crates/alakir-supervisor/src/main.rs) still uses
Root grants. Preserve the boot probes while replacing that mechanism.

## Checking crate contracts

[contracts.toml](../../os/formal/contracts.toml) records assumptions as
`provider.property` references. Each guarantee names its local Quint checks
once or explicitly declares `open = true`. The supervisor is a candidate
owner for prefix provisioning. The storage crates are proposed boundaries.
S3 is an external model. Durability still uses its own checkpoint map, so
its checks do not establish integration with Checkpoints.

Run from the repository root with Python 3.11+ and Quint 0.29.

```sh
python3 os/formal/contracts.py list
python3 os/formal/contracts.py show alakir-checkpoints
python3 os/formal/contracts.py search prefix
python3 os/formal/contracts.py validate
python3 os/formal/contracts.py check alakir-checkpoints
python3 os/formal/contracts.py check
python3 -m unittest discover -s os/formal
```

`validate` rejects cycles, missing providers and checks that are absent
or have the wrong type. `check` also runs TLC on the selected crate and
its transitive providers, or on all models when no crate is specified.
It needs Java, Quint's Apalache compiler and TLC. Set `APALACHE_JAR` and
`TLA2TOOLS_JAR` to override the local Quint and VS Code defaults.
Both commands fail if any selected guarantee or transitive dependency is open.

Passing checks cover the finite models. The association between a claim
and its predicates still needs human review, as does whether the Rust
implementation satisfies the model.

## Storage foundation — S3

[S3.qnt](../../os/formal/S3.qnt) models a single bucket. Reuse its pure functions
with the caller's bucket state. Only the finite harness owns the variable
`bucket`. The two components of a key stand for a complete logical prefix and
an opaque name. Listings fit on [one page](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html).

Assume [single-key atomicity and strong consistency](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Welcome.html).
[Conditional PUT](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html)
on an existing key returns a failed precondition even for equal bytes.
The namespace must decide whether to accept a retry.
Only an authorized [GET](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)
can establish absence. The model omits deletion, multipart uploads, pending
requests, pagination and provider-specific behavior. It makes no progress claim.

```sh
quint -r os/formal/S3.qnt::S3
```

Try `getObject(empty, ("p", "1"))` and then
`getObject(putObject(empty, ("p", "1"), "x", true)._1, ("p", "1"))`.
The first tuple field of a PUT is the resulting bucket. The second is the reply.
A separate environment must model per-caller outages, retryable conflicts
and lost replies. A lost request leaves the bucket unchanged. A lost reply
can hide a completed write. Neither establishes absence.

The finite harness checks three keys and two values. Use
`quint run os/formal/S3.qnt --invariant=safety` for simulation.

## Immutable namespaces

[ImmutableNamespace.qnt](../../os/formal/ImmutableNamespace.qnt) imports S3.
One namespace owns one bucket. The caller must already be authorized for that
bucket. A prefix groups keys inside it. All writers must use conditional
creation, with no external overwrite, expiry or deletion. Under those
assumptions the winning value cannot change between a failed create and
the comparison read, so the model combines them into one logical operation.

Start in the module directory so the Quint 0.29 REPL resolves the S3 import.

```sh
cd os/formal
quint -r ImmutableNamespace.qnt::ImmutableNamespace
```

```quint
val k = ("p", "1")
val ns = write(empty, k, "x")._1
write(ns, k, "x")
write(ns, k, "y")
read(ns, k)
```

Expect Accepted, Conflict and Found("x"). The finite harness checks
`writesOK`, `isolated` and `listingsOK` for two buckets, three keys each and
two values. It covers state separation. Choosing the correct bucket for a
caller and reconciling interrupted requests remain separate obligations.

## Checkpoints — which WAL references can recovery discover?

Each group owns an initially empty prefix. Only `publish` writes there.
Uploads may finish in any order. Publication of position 2 requires a
reference at position 1. Immutability keeps that predecessor in place
between the read and the write. With a complete listing, counting the
group's keys therefore gives its last published index.

The caller must supply the digest of a committed segment already stored
durably. The checkpoint model checks reference order only. It cannot tell
whether the bytes exist in CAS.

```sh
cd os/formal
quint -r Checkpoints.qnt::Checkpoints
```

```quint
init
publish(bucket, "A", 2, "y")
val a = publish(bucket, "A", 1, "x")._1
publish(a, "A", 1, "x")
publish(a, "A", 1, "y")
publish(a, "A", 2, "y")
lastIndex(a, "B")
```

Expect Gap, Published on retry, Conflict, Published and 0. TLC checked
`contiguous`, `publicationOK`, `boundsOK` and temporal `monotonic` across
225 reachable states with two groups, three positions and two digests.

## Durability 1 — when can a replica reclaim a WAL payload?

[Durability.qnt](../../os/formal/durability/Durability.qnt) starts at acknowledgment
of two committed segments on at least two of three disks. Raft supplies
this premise. No disk is repaired. Upload stores an object. Publication
adds an immutable index-to-digest reference. Objects and references
remain visible. Uploads can finish in either order. Segment 2 must wait for
publication of segment 1 before it can publish. These segments are incremental, not full snapshots.

**referencesOK** checks the digest and presence of every referenced object.
**contiguous** checks that every published index has a readable prefix.
**stableHistory** checks that checkpointed prefixes never shrink.
**oneLossSafe** requires a local or discoverable remote copy of each
segment after at most one disk loss. Start the REPL from the repository root.

```sh
quint -r os/formal/durability/Durability.qnt::Durability
```

Enter one line at a time. The initial local replicas may vary.

```quint
init
upload(2)
publish(2)
readable(2)
checkpointed(2)
upload(1)
publish(1)
publish(2)
checkpointed(2)
```

The first publish(2) returns false even though its bytes are uploaded.
After publish(1), the retry succeeds and checkpointed(2) is true.

For exhaustive checking, run `python3 os/formal/map/build.py` from the root.
The [map builder](../../os/formal/README.md#refresh-the-offline-map)
compiles the same Quint source to temporary TLA+ and checks both TLC configs.
The normal step requires a checkpointed prefix. The uploadOnly step
intentionally violates oneLossSafe by reclaiming immediately after upload.
With copies on A and B, upload the object, lose A, then reclaim B. The bytes
survive in CAS but recovery has no digest. An independently durable way to
derive that digest would change the assumptions.

This checks payload availability only. It leaves out elections, checkpoint
contents, paginated discovery, full replay, repair, and liveness.

## Incremental plan

Each row is a proposed change with an observable completion condition.
The ordering follows dependencies, with the storage and execution work
able to proceed independently after the kernel contracts are established.

| Change | Evidence to require |
|---|---|
| Declare the two inbound block routes once. Use that declaration in provisioning and verification. | Check intended sender, receiver, slot and badge against an independent policy. Reject swapped senders and duplicate slots within a process. |
| Extend declarations to endpoints, shared memory and devices. Instantiate the graph at boot. | Prove installed rights stay within declared authority. Test boot failures, stale generations and device reassignment. Remove general delegation once all users migrate. |
| Specify IPC completion, cancellation and bounded queues. | Prove credit conservation. Model blocked peers and resets. Test progress under load with explicit fairness assumptions. |
| Split local WAL from disposable cache. Give CAS only Get and Put. | Crash at each flush boundary. Compare reads with an empty cache. Distinguish authoritative absence from unavailable storage. |
| Build Raft on stable local records. Archive committed history via CAS. | Check vote persistence, commit ordering and safe replacement. Restore from an independently discoverable checkpoint. Measure the unarchived suffix separately. |
| Compose replicated logs and fenced leases. | Check conditional append and stale-writer rejection. State acquisition rules before claiming deadlock freedom. |
| Build Mini-Neon and streams on logs, leases and CAS. | Exercise failover, retention and cold reconstruction of acknowledged data within the declared fault model. |
| Compose workers and Mini-Neon into Durable Objects, then durable execution. | Replay interrupted turns. Preserve unknown external outcomes across recovery. Test applications using workers, objects, databases and streams together. |

Use Verus for local code contracts, temporal models for protocol obligations,
Kinoko for fault schedules and QEMU for integration. Track the gap between
each model and the executing code. The archival recovery point and the exact
restart protocol remain open design decisions.
