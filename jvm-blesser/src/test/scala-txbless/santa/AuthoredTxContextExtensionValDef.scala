package santa

// AuthoredTxContextExtensionValDef — extends the `Transaction.valdef_scope` family with context-extension
// variants. The JVM parses inputs (with their context extensions) on the transaction's reader before outputs,
// so ValDefs in a context-extension box's ErgoTree should be visible to ValUses in output trees. Ergots creates
// a fresh ValDef store per context-extension value parse (input.ts:74), so these ValDefs are invisible.
//
// Blessed through TxEngine.validateBytes under the storage-rent vectors' synthetic context.

import io.circe.Json
import scorex.util.encode.Base16
import sigma.VersionContext
import sigma.ast.{BlockValue, BoxConstant, ErgoTree, SSigmaProp, SigmaPropConstant, ValDef, ValUse}
import sigma.ast.syntax.SigmaPropValue
import sigma.data.{CBox, TrivialProp}
import sigma.interpreter.ContextExtension
import sigma.serialization.SigmaSerializer
import org.ergoplatform.{ErgoBox, ErgoBoxCandidate, ErgoLikeTransaction}
import santa.runner.TxEngine

import RentFixtures._

object AuthoredTxContextExtensionValDef {
  val Path = "transaction/v6/authored/Transaction.valdef_scope.json"
  val Source = "santa:authored-tx-valdef-scope"
  private val Activated = 3
  private val H = AuthoredTxStorageRent.H

  private def ctx[A](f: => A): A = VersionContext.withVersions(Activated.toByte, Activated.toByte)(f)
  private def hex(a: Array[Byte]): String = Base16.encode(a)

  /** Build variant 1: CE box with ValDef(1) in its ErgoTree, output with ValUse(1).
    * Returns (txHex, ceBoxBytes). */
  private def buildVariant1(): (String, Array[Byte]) = ctx {
    val nestedSBox = candidate(1L, 1,
      ErgoTree(ErgoTree.ZeroHeader, IndexedSeq(),
        BlockValue(IndexedSeq(ValDef(1, SigmaPropConstant(TrivialProp.TrueProp))),
          ValUse(1, SSigmaProp)).asInstanceOf[SigmaPropValue]))
    val nestedBox = nestedSBox.toBox(scorex.util.bytesToId(digest("santa:tx-ce:var1-nested")), 0.toShort)
    val nestedBoxVal = BoxConstant(CBox(nestedBox))
    val ceBoxCandidate = candidate(1000000L, 1, TrueTree, regs = Map(ErgoBox.R4 -> nestedBoxVal))
    val ceBox = ceBoxCandidate.toBox(scorex.util.bytesToId(digest("santa:tx-ce:var1-cebox")), 0.toShort)
    val ext = ContextExtension(Map(1.toByte -> BoxConstant(CBox(ceBox))))
    val out0 = candidate(500000L, 1, TrueTree)
    val out1 = candidate(500000L, 1,
      ErgoTree(ErgoTree.ZeroHeader, IndexedSeq(),
        ValUse(1, SSigmaProp).asInstanceOf[SigmaPropValue]))
    val t = tx(Seq(input(ceBox, ext)), Seq(out0, out1))
    (hex(txBytes(t)), ceBox.bytes)
  }

  /** Build variant 2: CE box with bare ValUse(1) (no ValDef).
    * Returns (txHex, ceBoxBytes). */
  private def buildVariant2(): (String, Array[Byte]) = ctx {
    val ceBoxCandidate = candidate(1000000L, 1,
      ErgoTree(ErgoTree.ZeroHeader, IndexedSeq(),
        ValUse(1, SSigmaProp).asInstanceOf[SigmaPropValue]))
    val ceBox = ceBoxCandidate.toBox(scorex.util.bytesToId(digest("santa:tx-ce:var2-cebox")), 0.toShort)
    val ext = ContextExtension(Map(1.toByte -> BoxConstant(CBox(ceBox))))
    val out0 = candidate(1000000L, 1, TrueTree)
    val t = tx(Seq(input(ceBox, ext)), Seq(out0))
    (hex(txBytes(t)), ceBox.bytes)
  }

  /** Build variant 3: CE box with nested SBox whose tree has ValDef(1), output with ValUse(1).
    * Returns (txHex, ceBoxBytes). */
  private def buildVariant3(): (String, Array[Byte]) = ctx {
    val nestedSBox = candidate(1L, 1,
      ErgoTree(ErgoTree.ZeroHeader, IndexedSeq(),
        BlockValue(IndexedSeq(ValDef(1, SigmaPropConstant(TrivialProp.TrueProp))),
          ValUse(1, SSigmaProp)).asInstanceOf[SigmaPropValue]))
    val nestedBox = nestedSBox.toBox(scorex.util.bytesToId(digest("santa:tx-ce:var3-nested")), 0.toShort)
    val nestedBoxVal = BoxConstant(CBox(nestedBox))
    val ceBoxCandidate = candidate(1000000L, 1, TrueTree, regs = Map(ErgoBox.R4 -> nestedBoxVal))
    val ceBox = ceBoxCandidate.toBox(scorex.util.bytesToId(digest("santa:tx-ce:var3-cebox")), 0.toShort)
    val ext = ContextExtension(Map(1.toByte -> BoxConstant(CBox(ceBox))))
    val out0 = candidate(500000L, 1, TrueTree)
    val out1 = candidate(500000L, 1,
      ErgoTree(ErgoTree.ZeroHeader, IndexedSeq(),
        ValUse(1, SSigmaProp).asInstanceOf[SigmaPropValue]))
    val t = tx(Seq(input(ceBox, ext)), Seq(out0, out1))
    (hex(txBytes(t)), ceBox.bytes)
  }

  private def entry(name: String, description: String, txHex: String, ceBoxBytes: Array[Byte],
                    wantValid: Boolean, reasonMention: Option[String]): Json = {
    val inHex = Seq(hex(ceBoxBytes))
    val vOrThrow = scala.util.Try(TxEngine.validateBytes(txHex, inHex, Nil,
      AuthoredTxStorageRent.headersHex, AuthoredTxStorageRent.preHeader, AuthoredTxStorageRent.params))
    vOrThrow match {
      case scala.util.Success(v) =>
        if (wantValid) {
          require(v.valid, s"$name: want accept, got valid=false reason=${v.reason.getOrElse("")}")
        } else {
          require(!v.valid, s"$name: want reject, got valid=true")
          reasonMention.foreach { mention =>
            require(v.reason.exists(_.contains(mention)),
              s"$name: want '$mention' in reason, got ${v.reason.getOrElse("")}")
          }
        }
        Json.obj(
          "name"                 -> Json.fromString(name),
          "source"               -> Json.fromString(Source),
          "description"          -> Json.fromString(description),
          "tx_bytes_hex"         -> Json.fromString(txHex),
          "input_boxes_hex"      -> Json.arr(inHex.map(Json.fromString): _*),
          "data_input_boxes_hex" -> Json.arr(),
          "headers_hex"          -> Json.arr(AuthoredTxStorageRent.headersHex.map(Json.fromString): _*),
          "preHeader"            -> AuthoredTxStorageRent.preHeader,
          "parameters"           -> AuthoredTxStorageRent.params,
          "context"              -> Json.obj("height" -> Json.fromInt(H)),
          "version"              -> Json.obj("activated" -> Json.fromInt(Activated),
                                             "ergoTree"  -> Json.fromInt(Activated)),
          "expected"             -> Json.obj(
            "valid"  -> Json.fromBoolean(v.valid),
            "cost"   -> v.cost.map(Json.fromLong).getOrElse(Json.Null),
            "reason" -> v.reason.map(Json.fromString).getOrElse(Json.Null)))
      case scala.util.Failure(t) =>
        // Parse-time exception = reject (the JVM throws during input parsing)
        if (wantValid) {
          sys.error(s"$name: want accept, got parse exception: ${t.getClass.getName}: ${t.getMessage}")
        } else {
          reasonMention.foreach { mention =>
            val msg = s"${t.getClass.getName}: ${t.getMessage}"
            require(msg.contains(mention), s"$name: want '$mention' in exception, got $msg")
          }
          Json.obj(
            "name"                 -> Json.fromString(name),
            "source"               -> Json.fromString(Source),
            "description"          -> Json.fromString(description),
            "tx_bytes_hex"         -> Json.fromString(txHex),
            "input_boxes_hex"      -> Json.arr(inHex.map(Json.fromString): _*),
            "data_input_boxes_hex" -> Json.arr(),
            "headers_hex"          -> Json.arr(AuthoredTxStorageRent.headersHex.map(Json.fromString): _*),
            "preHeader"            -> AuthoredTxStorageRent.preHeader,
            "parameters"           -> AuthoredTxStorageRent.params,
            "context"              -> Json.obj("height" -> Json.fromInt(H)),
            "version"              -> Json.obj("activated" -> Json.fromInt(Activated),
                                               "ergoTree"  -> Json.fromInt(Activated)),
            "expected"             -> Json.obj(
              "valid"  -> Json.fromBoolean(false),
              "cost"   -> Json.Null,
              "reason" -> Json.fromString(s"${t.getClass.getName}: ${t.getMessage}")))
        }
    }
  }

  def extract(): Json = {
    val (tx1, ceBox1) = buildVariant1()
    val (tx2, ceBox2) = buildVariant2()
    val (tx3, ceBox3) = buildVariant3()

    val entries = Seq(
      // Variant 1: CE box with ValDef(1) in its ErgoTree, output with ValUse(1)
      entry(
        "tx-ce-valdef-out0-valuse-out1-accept#0",
        "One transaction, one input, two outputs. The input's context extension holds an SBox whose " +
        "R4 register holds a BoxConstant wrapping a nested SBox; that nested SBox's ErgoTree is " +
        "BlockValue(ValDef(1, SigmaProp(true)), ValUse(1)). Output 0 is sigmaProp(true), output 1 " +
        "is the bare ValUse(1) (00 72 01). The JVM parses inputs (with their context extensions) on " +
        "the transaction's reader before outputs, so the ValDef(1) from the nested SBox's tree is in " +
        "the shared store when output 1's tree parses. An impl that creates a fresh ValDef store per " +
        "context-extension value parse (e.g. ergots at input.ts:74) rejects: the over-reject.",
        tx1, ceBox1, wantValid = true, reasonMention = None
      ),
      // Variant 2: CE box with bare ValUse(1) (no ValDef)
      entry(
        "tx-ce-valuse-no-def-reject#1",
        "One transaction, one input, one output. The input's context extension holds an SBox whose " +
        "ErgoTree is the bare ValUse(1) (no prior ValDef). The JVM rejects because the store is empty " +
        "when this ValUse is parsed (NoSuchElementException).",
        tx2, ceBox2, wantValid = false, reasonMention = Some("NoSuchElementException")
      ),
      // Variant 3: CE box with nested SBox whose tree has ValDef(1), output with ValUse(1)
      entry(
        "tx-ce-nested-sbox-valdef-out0-valuse-out1-accept#2",
        "One transaction, one input, two outputs. The input's context extension holds an SBox whose R4 " +
        "register holds a BoxConstant wrapping a nested SBox; that nested SBox's ErgoTree is " +
        "BlockValue(ValDef(1, SigmaProp(true)), ValUse(1)). Output 1 is the bare ValUse(1). The JVM " +
        "parses the CE box's registers during input parsing, so the ValDef(1) from the nested SBox's " +
        "tree is in the shared store when output 1's tree parses. An impl that creates a fresh ValDef " +
        "store per context-extension value parse (e.g. ergots) rejects: the over-reject.",
        tx3, ceBox3, wantValid = true, reasonMention = None
      )
    )
    Json.obj(
      "schema"     -> Json.fromString("santa-transaction/v1"),
      "op"         -> Json.fromString("Transaction.valdef_scope"),
      "blessed_by" -> Json.fromString("jvm:ergo-core-6.0.7-validateStateful"),
      "entries"    -> Json.arr(entries: _*)
    )
  }

  def writeVectors(vectorsRoot: java.nio.file.Path): Unit = {
    val path = vectorsRoot.resolve(Path)
    java.nio.file.Files.createDirectories(path.getParent)
    java.nio.file.Files.write(path, extract().spaces2.getBytes(java.nio.charset.StandardCharsets.UTF_8))
  }
}
