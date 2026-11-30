package santa

import io.circe.Json

/** Anchors the context-extension ValDef TRANSACTION vectors. `extract()` requires each verdict to be
 * the one the source predicts, so this pins the accept/reject split and validates the structure. */
class AuthoredTxContextExtensionValDefTest extends munit.FunSuite {
  private val B = AuthoredTxContextExtensionValDef
  private lazy val blessed = B.extract()
  private def entries: List[Json] =
    blessed.hcursor.downField("entries").as[List[Json]].fold(e => fail(s"entries: $e"), identity)
  private def str(e: Json, f: String): String = e.hcursor.get[String](f).toOption.getOrElse(fail(f))
  private def valid(e: Json): Boolean =
    e.hcursor.downField("expected").get[Boolean]("valid").toOption.getOrElse(fail("valid"))

  test("3 entries: 2 accepts (variants 1, 3) and 1 reject (variant 2)") {
    assertEquals(entries.size, 3)
    assertEquals(entries.count(valid), 2, "two accepts: CE ValDef visible to output ValUse")
    val rejects = entries.filterNot(valid)
    assertEquals(rejects.size, 1, "one reject: bare ValUse with no ValDef")
    rejects.foreach { e =>
      assertEquals(cost(e), None, s"${str(e, "name")}: an invalid spend has no cost")
      assert(e.hcursor.downField("expected").get[String]("reason").toOption.exists(_.nonEmpty),
        s"${str(e, "name")}: must say why")
    }
  }

  test("variant 1 is accept (CE ValDef -> output ValUse)") {
    val v1 = entries.find(_.hcursor.get[String]("name").toOption.exists(_.contains("ce-valdef-out0"))).getOrElse(fail("variant 1 not found"))
    assert(valid(v1), "variant 1: CE box ValDef should be visible to output ValUse")
  }

  test("variant 2 is reject (bare ValUse, no ValDef)") {
    val v2 = entries.find(_.hcursor.get[String]("name").toOption.exists(_.contains("ce-valuse-no-def"))).getOrElse(fail("variant 2 not found"))
    assert(!valid(v2), "variant 2: bare ValUse with no ValDef should reject")
    assert(v2.hcursor.downField("expected").get[String]("reason").toOption.exists(_.nonEmpty),
      s"${str(v2, "name")}: must say why")
  }

  test("variant 3 is accept (nested SBox ValDef -> output ValUse)") {
    val v3 = entries.find(_.hcursor.get[String]("name").toOption.exists(_.contains("ce-nested-sbox"))).getOrElse(fail("variant 3 not found"))
    assert(valid(v3), "variant 3: nested SBox ValDef should be visible to output ValUse")
  }

  test("every entry carries the shared rent context and one input") {
    entries.foreach { e =>
      assertEquals(e.hcursor.get[String]("source").toOption, Some(B.Source))
      assertEquals(e.hcursor.downField("context").get[Int]("height").toOption, Some(AuthoredTxStorageRent.H))
      assertEquals(e.hcursor.downField("version").get[Int]("activated").toOption, Some(3))
      assertEquals(e.hcursor.downField("input_boxes_hex").as[List[String]].fold(_ => Nil, identity).size, 1)
    }
  }

  private def cost(e: Json): Option[Long] = e.hcursor.downField("expected").get[Long]("cost").toOption

  test("envelope + write") {
    assertEquals(blessed.hcursor.get[String]("op").toOption, Some("Transaction.valdef_scope"))
    assertEquals(blessed.hcursor.get[String]("blessed_by").toOption,
      Some("jvm:ergo-core-6.0.7-validateStateful"))
    B.writeVectors(java.nio.file.Paths.get("..", "vectors"))
  }
}
