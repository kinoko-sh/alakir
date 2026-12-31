// OS-NS-001 · Each namespace owns one bucket. All writers must use this
// interface. No deletion, expiration or unconditional writes behind its back.
module ImmutableNamespace {
  import S3 as s3 from "./S3"

  type Namespace = (s3::Bucket)
  type Write = Accepted | Conflict
  pure val empty: Namespace = s3::empty

  pure def read(ns: Namespace, k: s3::Key): s3::Read = s3::getObject(ns, k)
  pure def listPrefix(ns: Namespace, prefix: str): Set[s3::Key] =
    s3::listPrefix(ns, prefix)

  // A failed create alone tells us nothing about the existing bytes.
  pure def write(ns: Namespace, k: s3::Key, value: str): (Namespace, Write) = {
    val result = s3::putObject(ns, k, value, true)
    val accepted = result._2 == s3::Stored or read(result._1, k) == s3::Found(value)
    (result._1, if (accepted) Accepted else Conflict)
  }

  // Finite harness. Two namespaces can use the same keys independently.
  pure val names = Set("A", "B")
  pure val keysToCheck = Set(("p", "1"), ("p", "2"), ("q", "1"))
  pure val valuesToCheck = Set("x", "y")
  var spaces: str -> Namespace
  action init = spaces' = names.mapBy(_ => empty)

  def install(name: str, k: s3::Key, value: str): str -> Namespace =
    spaces.set(name, write(spaces.get(name), k, value)._1)

  action step = {
    nondet name = names.oneOf()
    nondet k = keysToCheck.oneOf()
    nondet value = valuesToCheck.oneOf()
    spaces' = install(name, k, value)
  }

  pure def checkWrite(ns: Namespace, k: s3::Key, value: str): bool = {
    val before = read(ns, k)
    val result = write(ns, k, value)
    val after = result._1
    and {
      if (before == s3::NotFound)
        result._2 == Accepted and read(after, k) == s3::Found(value)
      else if (before == s3::Found(value)) result == (ns, Accepted)
      else result == (ns, Conflict),
      after.keys() == ns.keys().union(Set(k)),
      ns.keys().forall(other => read(after, other) == read(ns, other)),
    }
  }

  val writesOK = names.forall(n => keysToCheck.forall(k =>
    valuesToCheck.forall(v => checkWrite(spaces.get(n), k, v))))

  val isolated = names.forall(n => keysToCheck.forall(k =>
    valuesToCheck.forall(v => {
      val after = install(n, k, v)
      and {
        after.get(n) == write(spaces.get(n), k, v)._1,
        names.exclude(Set(n)).forall(other => after.get(other) == spaces.get(other)),
      }
    })))

  val listingsOK = names.forall(n => Set("p", "q", "missing").forall(prefix =>
    listPrefix(spaces.get(n), prefix) == keysToCheck.filter(k =>
      k._1 == prefix and read(spaces.get(n), k) != s3::NotFound)))

  val safety = writesOK and isolated and listingsOK
}
