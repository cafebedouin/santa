package santa

// Authored eval vectors — `Global.serialize` rejects an empty collection whose runtime class
// mismatches the static type (`Coll[Int]` where `Coll[Byte]` or `Coll[Boolean]` is declared).
//
// The JVM's `serializeSValue` arm for SColl casts the runtime collection's backing array to the
// static element type's array class (`Array[Int]` → `Array[Byte]` or `Array[Boolean]`). For a
// non-empty collection ergots also errors (the cast is reached during item writing); for an empty
// collection the element-kind checks pass vacuously and ergots writes `Coll(0)` at cost 45 while
// the JVM still errors because the cast happens regardless of item count.
//
// The trees are hand-crafted: the Scala compiler rejects `if (false) Coll[Byte]() else Coll[Int]()`
// because both branches must have the same type, but the JVM's tree reader accepts the mismatched
// types and the serializer errors at runtime.

import io.circe.Json

object AuthoredEvalSerializeRuntimeClassEmptyWrongElem {
  val Op     = "Global.serialize_runtime_class_empty_wrong_elem"
  val Source = "santa:authored-serialize-runtime-class-empty-wrong-elem"
  val Stamp = "jvm:sigma-state-6.0.7"
  private val V3: Byte = 3

  private val dummyInput: Json =
    Json.obj("kind" -> Json.fromString("Int"), "value" -> Json.fromInt(0))

  /** (id, slug, tree, accepts, what) — the three rows: A (Coll[Byte] static, Coll[Int] runtime,
    * empty), B (Coll[Boolean] static, Coll[Int] runtime, empty), C (non-empty, both sides error). */
  private val rows: Seq[(String, String, String, Boolean, String)] = Seq(
    ("A", "static_coll_byte_runtime_coll_int_empty", "0b0cdc6a03dd019501000e001000", false,
      "`Global.serialize(if (false) Coll[Byte]() else Coll[Int]())` — an empty collection of the " +
      "wrong runtime class. STATIC TYPE: `Coll[Byte]`; RUNTIME VALUE: `Coll[Int]()` (empty). " +
      "REFUSED (`ClassCastException: class [I cannot be cast to class [B`). THE FINDING: ergots " +
      "accepts and returns `Coll(0)` at cost 45 because the element-kind checks pass vacuously on " +
      "an empty collection. The JVM's cast of the backing array to the static element type's array " +
      "class fires regardless of item count. **SEPARATING: empty wrong-class collection.**"),
    ("B", "static_coll_boolean_runtime_coll_int_empty", "0b0cdc6a03dd019501000d001000", false,
      "`Global.serialize(if (false) Coll[Boolean]() else Coll[Int]())` — same shape, Boolean " +
      "static type. STATIC TYPE: `Coll[Boolean]`; RUNTIME VALUE: `Coll[Int]()` (empty). " +
      "REFUSED (`ClassCastException: class [I cannot be cast to class [Z`). Same root cause as " +
      "A: the JVM casts the backing array regardless of item count. **SEPARATING: empty wrong-class " +
      "collection at Boolean element type.**"),
    ("C", "static_coll_byte_runtime_coll_int_nonempty", "0b0edc6a03dd019501000e001003020406", false,
      "`Global.serialize(if (false) Coll[Byte]() else Coll[Int](1, 2, 3))` — non-empty runtime " +
      "value. STATIC TYPE: `Coll[Byte]`; RUNTIME VALUE: `Coll[Int](1, 2, 3)`. REFUSED: both the " +
      "JVM and ergots error here (the cast is reached during item writing). CONTROL: confirms the " +
      "divergence is specific to empty collections, not all wrong-class cases."))

  def extract(): Map[String, Json] = {
    val entries = rows.zipWithIndex.map { case ((id, slug, tree, accepts, what), i) =>
      val name = s"$slug-${if (accepts) "accept" else "errored"}#$i"
      val script = s"[$id] $what"
      if (accepts) SpecExtract.authoredEntry(Op, script, tree, name, dummyInput, V3)
      else SpecExtract.authoredRejectEntry(Op, script, tree, name, dummyInput, V3)
    }
    Map(Op -> SpecExtract.authoredEnvelope(Op, entries, Source).mapObject(_.add("blessed_by", Json.fromString(Stamp))))
  }

  def writeVectors(outDir: java.nio.file.Path): Unit =
    SpecExtract.writeStaging("AuthoredEvalSerializeRuntimeClassEmptyWrongElem", extract(), outDir)
}
