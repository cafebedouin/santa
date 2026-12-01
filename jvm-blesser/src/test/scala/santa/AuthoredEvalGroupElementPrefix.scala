package santa

// Authored eval vectors: decoding a group element at evaluation time from 33 bytes whose first byte is 0x05 and whose
// x is valid (the generator's). The wire half, and why 0x05 is the byte worth pinning, are in
// `AuthoredWireGroupElementPrefix`.
//
// Two operations decode a point from bytes a script holds: `decodePoint(Coll[Byte])` (all versions) and, from v6,
// `Global.deserializeTo[GroupElement](Coll[Byte])`. Both reach `GroupElementSerializer.parse`, which refuses 0x05
// (`IllegalArgumentException: Invalid point encoding 0x5`), so the script fails. The bytes are a Coll[Byte] here, not a
// group element, so the TREE parses: a box can be created with it (the wire row
// `ErgoTree.group_element_compressed_prefix` `decodepoint-coll-05-v3-accept#4` pins that), and the refusal is its spend.
// A decoder that takes 0x05 as a compact tag and picks the even y (the RustCrypto `sec1` crate's Compact tag, from
// draft-jivsov-ecc-compact, as k256 decodes it; SEC 1 itself defines no 0x05) gets the generator and the script returns
// true.
//
// Rows: the bytes from context variable 1 (the entry's input) with 0x02, 0x03 and 0x05; the same bytes as a constant
// in the v6.0.8 compiler's tree with 0x02 and 0x05, each at tree version 3 and at tree version 0 (unsized; the 0x02 row
// at tree version 0 is the last entry, #8); and `deserializeTo[GroupElement]` with 0x02 and 0x05. Every reject's cause
// is asserted: `Invalid point encoding 0x5`.

import io.circe.Json
import scorex.util.encode.Base16
import sigma.VersionContext
import sigma.ast.{BoolToSigmaProp, ByteArrayConstant, DecodePoint, EQ, ErgoTree, GetVar, Global, MethodCall,
  OptionGet, SCollection, SGlobalMethods, SGroupElement, SType, STypeVar, Value}
import sigma.ast.ErgoTree.ZeroHeader

object AuthoredEvalGroupElementPrefix {
  val Op     = "GroupElement.compressed_prefix"
  val Source = "santa:authored-group-element-compressed-prefix"
  val Stamp  = "jvm:sigma-state-6.0.7"
  val V3: Byte = VersionContext.V6SoftForkVersion // 3

  private val W = AuthoredWireGroupElementPrefix
  val G02: String = W.G
  val G03: String = W.with03(W.G)
  val G05: String = W.with05(W.G)

  private val dummyInput: Json = Json.obj("kind" -> Json.fromString("Int"), "value" -> Json.fromInt(0))
  private def bytesInput(hex: String): Json =
    Json.obj("kind" -> Json.fromString("Coll[Byte]"), "value_hex" -> Json.fromString(hex))

  private def hexAt(root: Value[SType], v: Byte): String =
    VersionContext.withVersions(V3, v) {
      val header = if (v == 0) ZeroHeader else ErgoTree.setSizeBit(ErgoTree.headerWithVersion(ZeroHeader, v))
      Base16.encode(sigma.santa.LenientErgoTree.serialize(header, root))
    }

  private def groupGenerator: Value[SType] =
    MethodCall.typed[Value[SType]](Global, SGlobalMethods.groupGeneratorMethod, IndexedSeq.empty, Map.empty)
  private def bytes(hex: String) = ByteArrayConstant(Base16.decode(hex).get)
  private def eqG(ge: Value[SType]) = EQ(ge, groupGenerator)
  private def decodeVar1: Value[SType] =
    DecodePoint(OptionGet(GetVar(1.toByte, SCollection.SByteArray)).asInstanceOf[Value[SCollection.SByteArray]])
  private def deserializeTo(hex: String): Value[SType] =
    MethodCall.typed[Value[SType]](Global, SGlobalMethods.deserializeToMethod,
      IndexedSeq(bytes(hex)), Map(STypeVar("T") -> SGroupElement))

  /** `decodePoint(getVar[Coll[Byte]](1).get) == groupGenerator`, a Boolean root, v3. */
  val VarTree: String = hexAt(eqG(decodeVar1), V3)
  /** `sigmaProp(decodePoint(<Coll[Byte] constant>) == groupGenerator)`, the v6.0.8 compiler's bytes (constants inline,
    * not segregated): size-flagged at tree version 3, unsized at 0. The test decodes each back to its structure. */
  def constTree(hex: String, v: Byte): String = v match {
    case 3 => AuthoredWireGroupElementPrefix.decodePointTree(hex)
    case 0 => "00d193ee0e21" + hex + "db6a01dd"
    case _ => sys.error(s"constTree: tree version $v not authored")
  }
  /** `sigmaProp(deserializeTo[GroupElement](<Coll[Byte] constant>) == groupGenerator)`, v3, the compiler's bytes. */
  def deserTree(hex: String): String = "0b2fd193dc6a04dd010e21" + hex + "07db6a01dd"

  /** The structures those bytes must decode to (the test checks it). */
  def constRoot(hex: String): Value[SType] = BoolToSigmaProp(eqG(DecodePoint(bytes(hex))))
  def deserRoot(hex: String): Value[SType] = BoolToSigmaProp(eqG(deserializeTo(hex)))

  val WantCause = W.WantCause

  private def rejectV(script: String, tree: String, name: String, input: Json, ergoTree: Int): Json = {
    EvalCore.evalAppliedOutcome(tree, input, V3)._2 match {
      case Right(vc) => sys.error(s"$name: must be refused at evaluation, got $vc")
      case Left(t) =>
        val cs = W.causes(t)
        require(cs.contains(WantCause), s"$name: refused for another reason (want $WantCause): ${cs.mkString(" <- ")}")
    }
    SpecExtract.authoredRejectEntryV(Op, script, tree, name, input, V3, ergoTree)
  }
  private def acceptV(script: String, tree: String, name: String, input: Json, ergoTree: Int): Json =
    SpecExtract.authoredEntryV(Op, script, tree, name, input, V3, ergoTree)

  def extract(): Map[String, Json] = {
    val entries = Seq(
      acceptV("{ (b: Coll[Byte]) => decodePoint(b) == groupGenerator }, b = 02 ‖ X(g)  // the generator: true",
        VarTree, "decodepoint-var-02-true#0", bytesInput(G02), 3),
      acceptV("{ (b: Coll[Byte]) => decodePoint(b) == groupGenerator }, b = 03 ‖ X(g)  // the generator's negation: false",
        VarTree, "decodepoint-var-03-false#1", bytesInput(G03), 3),
      rejectV("{ (b: Coll[Byte]) => decodePoint(b) == groupGenerator }, b = 05 ‖ X(g)  // the reference's decodePoint " +
        "takes 0x00 (the identity), 0x02 and 0x03 only: `Invalid point encoding 0x5` -> errored. A decoder that reads " +
        "0x05 as a compact tag with y even (the `sec1` crate's Compact tag) returns the generator and true",
        VarTree, "decodepoint-var-05-errored#2", bytesInput(G05), 3),
      acceptV("sigmaProp(decodePoint(<Coll[Byte] 02 ‖ X(g)>) == groupGenerator), tree v3, the v6.0.8 compiler's bytes  " +
        "// TrueProp",
        constTree(G02, V3), "decodepoint-const-02-v3-true#3", dummyInput, 3),
      rejectV("sigmaProp(decodePoint(<Coll[Byte] 05 ‖ X(g)>) == groupGenerator), tree v3, the v6.0.8 compiler's bytes  " +
        "// the tree parses (an output can carry it); its spend: `Invalid point encoding 0x5` -> errored",
        constTree(G05, V3), "decodepoint-const-05-v3-errored#4", dummyInput, 3),
      rejectV("sigmaProp(decodePoint(<Coll[Byte] 05 ‖ X(g)>) == groupGenerator), tree v0, unsized  " +
        "// the same at tree version 0: `Invalid point encoding 0x5` -> errored",
        constTree(G05, 0.toByte), "decodepoint-const-05-v0-errored#5", dummyInput, 0),
      acceptV("sigmaProp(Global.deserializeTo[GroupElement](<Coll[Byte] 02 ‖ X(g)>) == groupGenerator), tree v3  " +
        "// TrueProp",
        deserTree(G02), "deserializeto-ge-02-true#6", dummyInput, 3),
      rejectV("sigmaProp(Global.deserializeTo[GroupElement](<Coll[Byte] 05 ‖ X(g)>) == groupGenerator), tree v3  " +
        "// the same serializer: `Invalid point encoding 0x5` -> errored",
        deserTree(G05), "deserializeto-ge-05-errored#7", dummyInput, 3),
      acceptV("sigmaProp(decodePoint(<Coll[Byte] 02 ‖ X(g)>) == groupGenerator), tree v0, unsized  " +
        "// the 0x02 twin of #5 at tree version 0: TrueProp",
        constTree(G02, 0.toByte), "decodepoint-const-02-v0-true#8", dummyInput, 0))

    Map(Op -> SpecExtract.authoredEnvelope(Op, entries, Source).mapObject(_.add("blessed_by", Json.fromString(Stamp))))
  }

  def writeVectors(outDir: java.nio.file.Path): Unit =
    SpecExtract.writeStaging("AuthoredEvalGroupElementPrefix", extract(), outDir)
}
