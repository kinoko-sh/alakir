// OS-DUR-001 | Durability > WAL > Publication and reclamation
module Durability {
  pure val nodes = Set("A", "B", "C")
  pure val segments = Set(1, 2)
  // Known to publishers and the checker. Recovery must discover these keys.
  pure val digest = Map(1 -> "d1", 2 -> "d2")

  var copies: int -> Set[str]
  var lost: Set[str]
  var objects: Set[str]
  var checkpoints: int -> str

  // Two commits, no repair. A disk with segment 2 also starts with segment 1.
  action init = {
    nondet second = nodes.powerset().filter(s => s.size() >= 2).oneOf()
    nondet first = nodes.powerset().filter(s => second.subseteq(s)).oneOf()
    all {
      copies' = Map(1 -> first, 2 -> second),
      lost' = Set(),
      objects' = Set(),
      checkpoints' = Map(),
    }
  }

  action upload(i: int): bool = all {
    copies.get(i) != Set(),
    not(objects.contains(digest.get(i))),
    objects' = objects.union(Set(digest.get(i))),
    copies' = copies, lost' = lost, checkpoints' = checkpoints,
  }

  def withCheckpoint(i: int): int -> str = checkpoints.put(i, digest.get(i))

  // Uploads can finish in any order. Publish only after the previous key exists.
  action publish(i: int): bool = all {
    copies.get(i) != Set(),
    objects.contains(digest.get(i)),
    not(checkpoints.keys().contains(i)),
    i == 1 or checkpoints.keys().contains(i - 1),
    checkpoints' = withCheckpoint(i),
    copies' = copies, lost' = lost, objects' = objects,
  }

  def readable(i: int): bool =
    if (checkpoints.keys().contains(i)) objects.contains(checkpoints.get(i))
    else false

  def checkpointed(i: int): bool = 1.to(i).forall(k => readable(k))

  def withoutCopy(n: str, i: int): int -> Set[str] =
    copies.setBy(i, s => s.exclude(Set(n)))

  action dropCopy(n: str, i: int, early: bool): bool = all {
    copies.get(i).contains(n),
    checkpointed(i) or (early and objects.contains(digest.get(i))),
    copies' = withoutCopy(n, i),
    lost' = lost, objects' = objects, checkpoints' = checkpoints,
  }

  action reclaim(n: str, i: int): bool = dropCopy(n, i, false)

  action loseDisk(n: str): bool = all {
    not(lost.contains(n)),
    lost' = lost.union(Set(n)),
    copies' = segments.mapBy(i => copies.get(i).exclude(Set(n))),
    objects' = objects, checkpoints' = checkpoints,
  }

  action advance(early: bool): bool = any {
    { nondet i = segments.oneOf()
      any { upload(i), publish(i) } },
    { nondet n = nodes.oneOf()
      any { loseDisk(n), { nondet j = segments.oneOf()
                           dropCopy(n, j, early) } } },
    all { lost == nodes, copies' = copies, lost' = lost,
          objects' = objects, checkpoints' = checkpoints },
  }
  action step = advance(false)
  action uploadOnly = advance(true)

  val typeOK = and {
    lost.subseteq(nodes),
    copies.keys() == segments,
    segments.forall(i => copies.get(i).subseteq(nodes.exclude(lost))),
    objects.subseteq(segments.map(i => digest.get(i))),
    checkpoints.keys().subseteq(segments),
  }
  val referencesOK = checkpoints.keys().forall(i =>
    checkpoints.get(i) == digest.get(i) and readable(i))
  val contiguous = checkpoints.keys().forall(i => checkpointed(i))
  val oneLossSafe = lost.size() <= 1 implies
    segments.forall(i => copies.get(i) != Set() or readable(i))
  temporal stableHistory = segments.forall(i =>
    always(checkpointed(i) implies always(checkpointed(i))))
}
