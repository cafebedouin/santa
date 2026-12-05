package santa

import io.circe.Json

/** Anchors the `Global.serialize_runtime_class_empty_wrong_elem` family. Three rows:
  * A (Coll[Byte] static / Coll[Int] runtime, empty), B (Coll[Boolean] static / Coll[Int] runtime,
  * empty) — both errored, ergots accepts; C (non-empty, both sides error) — control.
  * If A or B ever land on the same verdict as C, the family has stopped demonstrating that the
  * JVM's cast fires regardless of item count while ergots' vacuous checks accept empty wrong-class. */
class AuthoredEvalSerializeRuntimeClassEmptyWrongElemTest extends munit.FunSuite {
  private val B = AuthoredEvalSerializeRuntimeClassEmptyWrongElem
  private lazy val v = B.extract()
  private def entries: List[Json] = v(B.Op)
    .hcursor.downField("entries").as[List[Json]].fold(e => fail(s"entries: $e"), identity)
  private def str(e: Json, f: String): String = e.hcursor.get[String](f).toOption.getOrElse(fail(f))
  private def errored(e: Json): Boolean =
    e.hcursor.downField("expected").get[String]("error").toOption.contains("errored")
  private def row(id: String): Json = entries.filter(e => str(e, "script").startsWith(s"[$id]")) match {
    case List(e) => e
    case other   => fail(s"want one row [$id], got ${other.map(str(_, "name"))}")
  }

  test("3 rows: 2 errored (A B), 1 control (C both error)") {
    assertEquals(entries.size, 3)
    assertEquals(entries.count(errored), 3)
    Seq("A", "B", "C").foreach(id => assert(errored(row(id)), id))
  }

  test("A and B: empty wrong-class collections are refused by JVM but accepted by ergots") {
    assert(errored(row("A")), "A: Coll[Byte] static / Coll[Int] runtime (empty) is errored")
    assert(errored(row("B")), "B: Coll[Boolean] static / Coll[Int] runtime (empty) is errored")
    assert(str(row("A"), "script").contains("SEPARATING: empty wrong-class collection"),
      "A must say it separates on empty wrong-class")
    assert(str(row("B"), "script").contains("SEPARATING: empty wrong-class collection"),
      "B must say it separates on empty wrong-class")
  }

  test("C: non-empty wrong-class — both sides error (control)") {
    assert(errored(row("C")), "C: non-empty wrong-class is errored")
    assert(str(row("C"), "script").contains("CONTROL"),
      "C must be labeled as the control confirming divergence is empty-only")
  }

  test("every errored row says it SEPARATES or is CONTROL") {
    entries.foreach { e =>
      val d = str(e, "script")
      assert(d.contains("SEPARATING") || d.contains("CONTROL"),
        s"${str(e, "name")}: $d must say SEPARATING or CONTROL")
    }
  }

  test("envelope + write") {
    assertEquals(v(B.Op).hcursor.get[String]("blessed_by").toOption, Some("jvm:sigma-state-6.0.7"))
    val outDir = java.nio.file.Paths.get("target", "eval-authored")
    B.writeVectors(outDir)
    assert(java.nio.file.Files.exists(outDir.resolve(s"${B.Op}.json")))
  }
}
