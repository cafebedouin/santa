package santa

import io.circe.Json

/** Anchors the group-element first-byte wire family. `extract()` re-derives every verdict through `WireCanonicalize`
  * and asserts each reject's cause; this pins the shape: every reject has an accept twin that differs from it in the
  * point's first byte alone, and the bytes are the ones the evidence ran. */
class AuthoredWireGroupElementPrefixTest extends munit.FunSuite {
  private val B = AuthoredWireGroupElementPrefix
  private lazy val vectors = B.extract()

  private def entries(op: String): List[Json] = vectors(op)
    .hcursor.downField("entries").as[List[Json]].fold(e => fail(s"entries: $e"), identity)
  private def str(e: Json, f: String): String = e.hcursor.get[String](f).toOption.getOrElse(fail(f))
  private def isReject(e: Json): Boolean = e.hcursor.get[String]("error").toOption.contains("errored")

  test("three files: Constant 7 (3 rejects), SigmaBoolean 2 (1), ErgoTree 5 (2)") {
    assertEquals(vectors.keySet, Set(B.OpConstant, B.OpSigmaBoolean, B.OpErgoTree))
    assertEquals(entries(B.OpConstant).size, 7)
    assertEquals(entries(B.OpConstant).count(isReject), 3)
    assertEquals(entries(B.OpSigmaBoolean).size, 2)
    assertEquals(entries(B.OpSigmaBoolean).count(isReject), 1)
    assertEquals(entries(B.OpErgoTree).size, 5)
    assertEquals(entries(B.OpErgoTree).count(isReject), 2)
  }

  test("one kind per file; envelope santa-wire/v1, the 6.0.7 stamp") {
    Seq(B.OpConstant -> "Constant", B.OpSigmaBoolean -> "SigmaBoolean", B.OpErgoTree -> "ErgoTree").foreach {
      case (op, kind) =>
        entries(op).foreach(e => assertEquals(str(e, "kind"), kind, str(e, "name")))
        val c = vectors(op).hcursor
        assertEquals(c.get[String]("schema").toOption, Some("santa-wire/v1"))
        assertEquals(c.get[String]("blessed_by").toOption, Some("jvm:sigma-state-6.0.7"))
    }
  }

  test("every reject has an accept twin that differs only in the 0x05 byte") {
    Seq(B.OpConstant, B.OpSigmaBoolean, B.OpErgoTree).foreach { op =>
      val accepts = entries(op).filterNot(isReject).map(str(_, "bytes_hex")).toSet
      entries(op).filter(isReject).foreach { e =>
        val in = str(e, "bytes_hex")
        val i = Seq(B.G, B.G2, B.G3).map(p => in.lastIndexOf(B.with05(p))).max
        assert(i >= 0 && i % 2 == 0, s"${str(e, "name")}: no 05-prefixed point in $in")
        val twin = in.take(i) + "02" + in.drop(i + 2)
        assert(accepts.contains(twin), s"${str(e, "name")}: no accept twin $twin")
      }
    }
  }

  test("the bytes the evidence ran: the generator's x and the compiler's decodePoint tree") {
    assertEquals(B.G, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    assertEquals(B.decodePointTree(B.with05(B.G)),
      "0b2ad193ee0e210579be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798db6a01dd")
  }

  test("write staging files") {
    val outDir = java.nio.file.Paths.get("target", "wire-authored")
    B.writeVectors(outDir)
    Seq(B.OpConstant, B.OpSigmaBoolean, B.OpErgoTree).foreach(op =>
      assert(java.nio.file.Files.exists(outDir.resolve(s"$op.json")), op))
  }
}
