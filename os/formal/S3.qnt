// OS-S3-001 · A single bucket. Each operation takes one atomic step.
// Assume strong per-key consistency, authorized reads and complete one-page
// listings. A key is (prefix, name). Prefixes are disjoint, names are opaque.
module S3 {
  type Key = (str, str)
  type Bucket = Key -> str
  type Read = Found(str) | NotFound
  type Write = Stored | PreconditionFailed

  pure val empty: Bucket = Map()

  // The environment decides whether requests and replies arrive.
  pure def getObject(b: Bucket, k: Key): Read =
    if (b.keys().contains(k)) Found(b.get(k)) else NotFound

  pure def listPrefix(b: Bucket, prefix: str): Set[Key] =
    b.keys().filter(k => k._1 == prefix)

  // Normal PUT replaces the value. If-None-Match: * rejects any existing key.
  pure def putObject(b: Bucket, k: Key, value: str, ifAbsent: bool): (Bucket, Write) =
    if (ifAbsent and b.keys().contains(k)) (b, PreconditionFailed)
    else (b.put(k, value), Stored)

  // Finite check. Upper layers reuse the pure operations above.
  pure val keysToCheck = Set(("p", "1"), ("p", "2"), ("q", "1"))
  pure val valuesToCheck = Set("x", "y")
  var bucket: Bucket
  action init = bucket' = empty

  action step = {
    nondet k = keysToCheck.oneOf()
    nondet value = valuesToCheck.oneOf()
    nondet conditional = Set(true, false).oneOf()
    bucket' = putObject(bucket, k, value, conditional)._1
  }

  val readsOK = and {
    bucket.keys().forall(k => getObject(bucket, k) == Found(bucket.get(k))),
    keysToCheck.exclude(bucket.keys()).forall(k => getObject(bucket, k) == NotFound),
  }

  val listingsOK = Set("p", "q", "missing").forall(prefix =>
    listPrefix(bucket, prefix) ==
      keysToCheck.filter(k => k._1 == prefix and getObject(bucket, k) != NotFound))

  val writesOK = keysToCheck.forall(k => valuesToCheck.forall(value =>
    Set(true, false).forall(conditional => {
      val blocked = conditional and bucket.keys().contains(k)
      val result = putObject(bucket, k, value, conditional)
      val after = result._1
      and {
        if (blocked) result == (bucket, PreconditionFailed)
        else result._2 == Stored and getObject(after, k) == Found(value),
        keysToCheck.exclude(Set(k)).forall(other =>
          getObject(after, other) == getObject(bucket, other)),
        after.keys().subseteq(keysToCheck),
      }
    })))

  // Whichever concurrent creator wins, the other sees a failed precondition.
  // This includes retries with identical bytes.
  val firstWriterWins = keysToCheck.exclude(bucket.keys()).forall(k =>
    valuesToCheck.forall(x => valuesToCheck.forall(y => {
      val first = putObject(bucket, k, x, true)
      val second = putObject(first._1, k, y, true)
      first._2 == Stored and second == (first._1, PreconditionFailed)
    })))

  val safety = readsOK and listingsOK and writesOK and firstWriterWins
}
