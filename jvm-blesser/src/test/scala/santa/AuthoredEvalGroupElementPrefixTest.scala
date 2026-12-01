package santa

import io.circe.Json

/** Anchors the group-element first-byte eval family. `extract()` re-blesses through the reference and asserts each
  * reject's cause; this pins the verdicts, the versions, and the trees against the v6.0.8 compiler's bytes. */
class AuthoredEvalGroupElementPrefixTest extends munit.FunSuite {
  private val B = AuthoredEvalGroupElementPrefix
  private lazy val vectors = B.extract()
  private def entries: List[Json] = vectors(B.Op)
    .hcursor.downField("entries").as[List[Json]].fold(e => fail(s"entries: $e"), identity)
  private def byName(n: String): Json = entries.find(_.hcursor.get[String]("name").toOption.contains(n))
    .getOrElse(fail(s"missing $n"))
  private def exp(n: String) = byName(n).hcursor.downField("expected")

  test("9 entries: 4 errored, 5 accepted") {
    assertEquals(entries.size, 9)
    assertEquals(entries.count(e => e.hcursor.downField("expected").get[String]("error").toOption.contains("errored")), 4)
  }

  test("verdicts") {
    Seq("decodepoint-var-05-errored#2", "decodepoint-const-05-v3-errored#4", "decodepoint-const-05-v0-errored#5",
        "deserializeto-ge-05-errored#7").foreach { n =>
      assertEquals(exp(n).get[String]("error").toOption, Some("errored"), n)
    }
    assertEquals(exp("decodepoint-var-02-true#0").downField("value").get[Boolean]("value").toOption, Some(true))
    assertEquals(exp("decodepoint-var-03-false#1").downField("value").get[Boolean]("value").toOption, Some(false))
    Seq("decodepoint-const-02-v3-true#3", "deserializeto-ge-02-true#6", "decodepoint-const-02-v0-true#8").foreach { n =>
      assert(exp(n).get[String]("error").toOption.isEmpty, n)
      assertEquals(exp(n).downField("value").get[String]("raw_hex").toOption, Some("d3"), n)   // TrueProp
    }
  }

  test("the hand-written trees are the named structures, serialized inline (header and size aside)") {
    def body(root: sigma.ast.Value[sigma.ast.SType]): String = sigma.VersionContext.withVersions(B.V3, B.V3) {
      scorex.util.encode.Base16.encode(sigma.serialization.ValueSerializer.serialize(root))
    }
    Seq(B.G02, B.G05).foreach { p =>
      assertEquals(B.constTree(p, B.V3).drop(4), body(B.constRoot(p)))   // 0b 2a
      assertEquals(B.deserTree(p).drop(4), body(B.deserRoot(p)))         // 0b 2f
    }
    Seq(B.G02, B.G05).foreach { p =>
      assertEquals(B.constTree(p, 0.toByte).drop(2), body(B.constRoot(p)))  // 00
    }
    // and each parses back under the reference to a root that serializes to the same body
    Seq(B.constTree(B.G05, B.V3), B.deserTree(B.G05), B.constTree(B.G05, 0.toByte)).foreach { hex =>
      val tree = sigma.VersionContext.withVersions(B.V3, B.V3) {
        sigma.santa.LenientErgoTree.deserialize(scorex.util.encode.Base16.decode(hex).get) }
      val r = tree.root.fold(u => fail(s"unparsed: $u"), r => r: sigma.ast.Value[sigma.ast.SType])
      assert(hex.endsWith(body(r)), hex)
    }
    // the v6.0.8 compiler's output for sigmaProp(decodePoint(fromBase16("05…")) == groupGenerator), captured
    assertEquals(B.constTree(B.G05, B.V3),
      "0b2ad193ee0e210579be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798db6a01dd")
    assertEquals(B.deserTree(B.G05),
      "0b2fd193dc6a04dd010e210579be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179807db6a01dd")
  }

  test("versions: activated 3; tree 3 except the two v0 rows") {
    entries.foreach { e =>
      val v = e.hcursor.downField("version")
      val n = e.hcursor.get[String]("name").toOption.get
      assertEquals(v.get[Int]("activated").toOption, Some(3), n)
      assertEquals(v.get[Int]("ergoTree").toOption, Some(if (n.contains("-v0-")) 0 else 3), n)
    }
  }

  test("staging") {
    val out = java.nio.file.Paths.get("target/authored-staging")
    B.writeVectors(out)
    assert(java.nio.file.Files.exists(out.resolve(s"${B.Op}.json")))
  }
}
