// OS-CP-001 · A group owns a reserved prefix in an immutable namespace.
// Publishers supply the digest for an already durable, committed segment.
// This layer orders references. It cannot inspect the referenced payload.
module Checkpoints {
  import ImmutableNamespace as ns from "./ImmutableNamespace"
  import S3 as s3 from "./S3" // Read result constructors only.

  type Result = Published | Gap | Conflict | InvalidIndex
  // Finite encoding of positive log positions as object names.
  pure val names = Map(1 -> "1", 2 -> "2", 3 -> "3")

  pure def published(store: ns::Namespace, group: str, i: int): bool =
    if (names.keys().contains(i))
      ns::read(store, (group, names.get(i))) != s3::NotFound
    else false

  pure def lastIndex(store: ns::Namespace, group: str): int =
    ns::listPrefix(store, group).size()

  pure def publish(store: ns::Namespace, group: str, i: int, digest: str): (ns::Namespace, Result) =
    if (not(names.keys().contains(i))) (store, InvalidIndex)
    else if (i > 1 and not(published(store, group, i - 1))) (store, Gap)
    else {
      val result = ns::write(store, (group, names.get(i)), digest)
      (result._1, if (result._2 == ns::Accepted) Published else Conflict)
    }

  // Two independent groups share a bucket. Either publisher may retry
  // any position with the same or a conflicting digest.
  pure val groups = Set("A", "B")
  pure val digests = Set("x", "y")
  var bucket: ns::Namespace
  action init = bucket' = ns::empty

  action step = {
    nondet g = groups.oneOf()
    nondet i = names.keys().oneOf()
    nondet d = digests.oneOf()
    bucket' = publish(bucket, g, i, d)._1
  }

  // Counting listed keys gives the head only when there are no gaps.
  val contiguous = groups.forall(g =>
    names.keys().forall(i => published(bucket, g, i) == (i <= lastIndex(bucket, g))))

  // Specify behavior using the head, independently of the predecessor check.
  def checkPublish(g: str, i: int, d: str): bool = {
    val h = lastIndex(bucket, g)
    val result = publish(bucket, g, i, d)
    val after = result._1
    val key = (g, names.get(i))
    and {
      if (i > h + 1) result == (bucket, Gap)
      else if (i == h + 1) and {
        result._2 == Published,
        lastIndex(after, g) == h + 1,
        ns::read(after, key) == s3::Found(d),
      }
      else if (ns::read(bucket, key) == s3::Found(d)) result == (bucket, Published)
      else result == (bucket, Conflict),
      after.keys().exclude(Set(key)) == bucket.keys().exclude(Set(key)),
      bucket.keys().forall(k => ns::read(after, k) == ns::read(bucket, k)),
    }
  }

  val publicationOK = groups.forall(g => names.keys().forall(i =>
    digests.forall(d => checkPublish(g, i, d))))

  temporal monotonic = groups.forall(g => names.keys().forall(i =>
    always(published(bucket, g, i) implies always(published(bucket, g, i)))))

  val boundsOK = groups.forall(g => Set(0, 4).forall(i =>
    publish(bucket, g, i, "x") == (bucket, InvalidIndex)))

  val safety = contiguous and publicationOK and boundsOK
}
