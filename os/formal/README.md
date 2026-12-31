# AlakirOS verification map

[Open the interactive map](index.html) · Choose **Focus** for one component or **Evidence** for the embedded sources, explanations and tool output. Download the HTML and open it locally if your repository viewer displays its source.

**You are here** → Durability → Losing one disk → Finding the WAL payload

**Current question** · When can we discard the last local copy of a write?

## The big picture

Each parent is a goal. Its children are smaller claims we need to establish.
A check covers only the claim beside it. This is a working outline, not an
exhaustive list of obligations.

```text
AlakirOS
├─ Durability · Can we recover acknowledged writes after losing one disk?
│  ├─ Raft stored the write on a quorum before acknowledgment     ASSUMED
│  ├─ Recovery can still find the payload
│  │  ├─ Reclaiming after publication is safe    OS-DUR-001      TLC  ← HERE
│  │  ├─ Published objects remain readable and discoverable       ASSUMED
│  │  └─ A late publication preserves the prefix  OS-DUR-001      TLC
│  └─ Replay reconstructs the committed state in order            OPEN
├─ Isolation · Can processes use only their declared authority?
│  ├─ Block endpoint grants select distinct badges  OS-IPC-001    VERUS
│  └─ Installed capabilities match the declared topology          OPEN
├─ Progress · Can critical services advance under overload?       OPEN
└─ Effects · Can recovery avoid repeating irreversible work?      OPEN
```

**TLC** checked the finite model compiled from Quint. **VERUS** proved a Rust source contract.
**ASSUMED** is a promise borrowed from another component for this check.
**OPEN** means this map has no evidence for the claim yet.

## OS-DUR-001 · Recovering a WAL prefix

| | |
|---|---|
| We assume | Two committed segments start on a quorum. Published keys stay visible and immutable. |
| We check | Reclaiming only a fully published prefix tolerates one disk loss. Late publication cannot shrink the prefix. |
| Why it matters | Mini-Neon and streams need the bytes before they can replay a committed log. |
| What breaks | Upload → lose disk A → reclaim B. CAS has the bytes but recovery lacks the digest. |
| Still open | Real Raft behavior, paginated discovery, repair and replay. |

[Read the model](durability/Durability.qnt) · [Safe policy](durability/Durability.cfg) · [Failing policy](durability/UploadOnly.cfg) · [Run both](../../docs/os/30-verification.md#durability-1--when-can-a-replica-reclaim-a-wal-payload)

**Next question** · What visibility guarantees must the namespace provide during recovery?

## OS-IPC-001 · Block endpoint isolation

Given the declared inputs, the grant function selects separate client and
system badges. The supervisor must still install them in the intended slots.

[Read the proof](block_endpoint.rs) · [Kernel function](../crates/alakir-kernel/src/proc/ipc/endpoint.rs) · [Run Verus](../../docs/os/30-verification.md#first-check--block-endpoint-badges)

## Refresh the offline map

Edit the draft contracts and dependencies in [contracts.js](map/contracts.js).
Each component lists its providers and one or more assumption/guarantee pairs.
The optional third item of a pair links to an evidence entry in [app.js](map/app.js).
For a new formal check, also register its command and source files in
[build.py](map/build.py). Review the explanation and its limits when a proof changes.

Run `python3 os/formal/map/build.py` from the repository root. This compiles Quint 0.29.0 to temporary TLA+ using Apalache 0.50.3 and runs TLC
(including the expected counterexample), Verus and Lean 4.36.0 before writing
`os/formal/index.html`. Set `TLA2TOOLS_JAR`, `APALACHE_JAR` and `VERUS` to override local
tool discovery. Only the single generated HTML file is needed to read the map.
The evidence is a snapshot from generation time.
