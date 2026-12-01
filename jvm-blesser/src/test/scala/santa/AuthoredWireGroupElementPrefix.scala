package santa

// Authored wire vectors: the first byte of a 33-byte group element, with a VALID x coordinate.
//
// The reference reads a group element as 33 bytes (`GroupElementSerializer.parse`, sigma-state 6.0.7
// `GroupElementSerializer.scala:35-42`): a first byte of 0x00 is the identity point (the other 32 bytes are not read
// as a coordinate), and any other first byte goes to BouncyCastle's `ECCurve.decodePoint`, which takes 0x02 / 0x03
// (compressed, y even / odd) and refuses every other first byte at this length: 0x04, 0x06 and 0x07 with
// `Incorrect length for … encoding`, the rest with `IllegalArgumentException("Invalid point encoding 0x..")`. So of
// the 256 first bytes only 0x00, 0x02 and 0x03 parse.
//
// SEC 1 (v2.0 §2.3.3) defines 0x00, 0x02 / 0x03 and 0x04 only. The RustCrypto `sec1` crate also reads a 33-byte
// Compact tag, 0x05 (x alone, from draft-jivsov-ecc-compact), and k256 decodes it as the point with that x and even y,
// so a decoder built that way reads `05 ‖ X` as the point `02 ‖ X`. The reference does not: the rows below put a
// VALID x (the generator's, and 2g's, both with even y, so `05 ‖ X` names a point that exists) behind 0x05 and pin
// the reference's refusal, at every carrier that reads a
// group element on the wire: a GroupElement constant, a SigmaProp(ProveDlog) and a SigmaProp(ProveDHTuple) constant,
// a ProveDlog SigmaBoolean, and a P2PK tree, unsized and size-flagged (a size-flagged tree degrades only on a
// ValidationException, and this is an IllegalArgumentException, so it rejects). Each reject has its accept twin, the
// same bytes with 0x02 (and 0x03 where a constant takes one).
//
// The corpus already has a 0x05 point (`ErgoTree.sheader_constant_v3_malformed_pk_reject`, inside a v3 SHeader
// constant), whose x is zero: not on the curve, so a decoder refuses it for that reason as well. These rows are the
// on-curve case, where the first byte is the only thing wrong.
//
// The last ErgoTree row is the creation side of the eval family `GroupElement.compressed_prefix`: the tree
// `sigmaProp(decodePoint(<Coll[Byte] 05 ‖ X(g)>) == groupGenerator)` carries the bytes as a Coll[Byte], not as a group
// element, so it PARSES (a box can be created with it); its spend fails at evaluation.
//
// extract() re-derives every verdict through `WireCanonicalize` and asserts each reject's cause: an
// IllegalArgumentException whose message is `Invalid point encoding 0x5`.

import io.circe.Json
import scorex.util.encode.Base16
import sigma.crypto.CryptoConstants
import sigma.serialization.GroupElementSerializer

object AuthoredWireGroupElementPrefix {
  val Source = "santa:authored-group-element-compressed-prefix"
  val Stamp  = "jvm:sigma-state-6.0.7"
  val OpConstant     = "Constant.group_element_compressed_prefix"
  val OpSigmaBoolean = "SigmaBoolean.group_element_compressed_prefix"
  val OpErgoTree     = "ErgoTree.group_element_compressed_prefix"
  private val Activated: Byte = 3

  private val group = CryptoConstants.dlogGroup
  private def pointHex(k: Int): String = {
    val p = if (k == 1) group.generator else group.exponentiate(group.generator, java.math.BigInteger.valueOf(k.toLong))
    Base16.encode(GroupElementSerializer.toBytes(p))
  }
  /** g, 2g and 3g: each compresses with 0x02 (even y), so `05 ‖ X` is a second spelling of an existing point. */
  val G: String  = pointHex(1)
  val G2: String = pointHex(2)
  val G3: String = pointHex(3)
  require(Seq(G, G2, G3).forall(_.startsWith("02")), s"g, 2g, 3g must have even y: $G $G2 $G3")
  val XG: String = G.drop(2)
  def with05(p: String): String = "05" + p.drop(2)
  def with03(p: String): String = "03" + p.drop(2)

  /** `sigmaProp(decodePoint(<Coll[Byte] b>) == groupGenerator)`, size-flagged v3, as the v6.0.8 compiler writes it
    * (`ee` DecodePoint, `0e21` a 33-byte Coll[Byte] constant, `db6a01dd` Global.groupGenerator). */
  def decodePointTree(b: String): String = "0b2ad193ee0e21" + b + "db6a01dd"

  private def version(treeVersion: Int): Json =
    Json.obj("activated" -> Json.fromInt(Activated.toInt), "ergoTree" -> Json.fromInt(treeVersion))

  private def entry(kind: String, name: String, description: String, in: String, treeVersion: Int,
                    extra: (String, Json)*): Json =
    Json.obj(Seq(
      "name" -> Json.fromString(name), "kind" -> Json.fromString(kind),
      "source" -> Json.fromString(Source), "description" -> Json.fromString(description),
      "bytes_hex" -> Json.fromString(in)) ++ extra ++ Seq("version" -> version(treeVersion)): _*)

  private def accept(kind: String, name: String, description: String, in: String, treeVersion: Int): Json = {
    val out = WireCanonicalize.canonicalize(kind, in, Activated, treeVersion.toByte)
    require(out == in, s"$name: the JVM must round-trip an accept vector to itself: in $in, out $out")
    entry(kind, name, description, in, treeVersion)
  }

  /** The cause chain of a refusal, outermost first: `Class(message)`. */
  def causes(t: Throwable): List[String] =
    Iterator.iterate(t)(_.getCause).takeWhile(_ != null).map(c => s"${c.getClass.getSimpleName}(${c.getMessage})").toList

  val WantCause = "IllegalArgumentException(Invalid point encoding 0x5)"

  private def reject(kind: String, name: String, description: String, in: String, treeVersion: Int): Json = {
    scala.util.Try(WireCanonicalize.canonicalize(kind, in, Activated, treeVersion.toByte)) match {
      case scala.util.Success(out) => sys.error(s"$name: must be REFUSED, round-tripped to $out")
      case scala.util.Failure(t) =>
        val cs = causes(t)
        require(cs.contains(WantCause), s"$name: refused for another reason (want $WantCause): ${cs.mkString(" <- ")}")
    }
    entry(kind, name, description, in, treeVersion, "error" -> Json.fromString("errored"))
  }

  private def envelope(op: String, entries: Seq[Json]): Json = Json.obj(
    "schema"     -> Json.fromString("santa-wire/v1"),
    "op"         -> Json.fromString(op),
    "blessed_by" -> Json.fromString(Stamp),
    "entries"    -> Json.arr(entries: _*))

  private val Why05 =
    " The reference's `GroupElementSerializer` reads 33 bytes and BouncyCastle's `decodePoint` takes only 0x02 and " +
    "0x03 (0x00 is the identity, read separately), so it refuses 0x05 (`Invalid point encoding 0x5`). x here is " +
    "valid and its point has even y, so a decoder that takes 0x05 as a compact tag and picks the even y (as the " +
    "RustCrypto `sec1` crate's Compact tag, from draft-jivsov-ecc-compact, decodes in k256; SEC 1 itself defines no " +
    "0x05) reads the same point as `02 ‖ X` and accepts bytes the reference refuses."

  def extract(): Map[String, Json] = {
    val constant = Seq(
      reject("Constant", "ge-constant-05-generator-reject#0",
        "A GroupElement constant (`07`) whose point is `05 ‖ X(g)`, X the generator's x coordinate." + Why05,
        "07" + with05(G), Activated),
      accept("Constant", "ge-constant-02-generator-accept#1",
        "CONTROL: the same constant with 0x02, the generator itself. Round-trips to its own bytes.",
        "07" + G, Activated),
      accept("Constant", "ge-constant-03-generator-accept#2",
        "CONTROL: the same x with 0x03, the generator's negation. Round-trips to its own bytes.",
        "07" + with03(G), Activated),
      reject("Constant", "provedlog-constant-05-generator-reject#3",
        "A SigmaProp constant (`08`) holding ProveDlog (`cd`) whose key is `05 ‖ X(g)`." + Why05,
        "08cd" + with05(G), Activated),
      accept("Constant", "provedlog-constant-02-generator-accept#4",
        "CONTROL: the same SigmaProp(ProveDlog) constant with 0x02. Round-trips to its own bytes.",
        "08cd" + G, Activated),
      reject("Constant", "provedhtuple-constant-05-last-reject#5",
        "A SigmaProp constant holding ProveDHTuple (`ce`) over (g, 2g, 3g, 2g), each written with 0x02 except the last, " +
        "written `05 ‖ X(2g)`. One element is enough: the reference reads all four with the same serializer." + Why05,
        "08ce" + G + G2 + G3 + with05(G2), Activated),
      accept("Constant", "provedhtuple-constant-02-accept#6",
        "CONTROL: the same ProveDHTuple with all four elements written with 0x02. Round-trips to its own bytes.",
        "08ce" + G + G2 + G3 + G2, Activated))

    val sigmaBoolean = Seq(
      reject("SigmaBoolean", "provedlog-05-generator-reject#0",
        "A ProveDlog SigmaBoolean (`cd`) whose key is `05 ‖ X(g)`." + Why05,
        "cd" + with05(G), Activated),
      accept("SigmaBoolean", "provedlog-02-generator-accept#1",
        "CONTROL: the same ProveDlog with 0x02. Round-trips to its own bytes.",
        "cd" + G, Activated))

    val ergoTree = Seq(
      reject("ErgoTree", "p2pk-05-generator-v0-reject#0",
        "A P2PK tree (`00 08cd …`, tree version 0, unsized, as every P2PK address encodes) whose key is `05 ‖ X(g)`." +
        Why05 + " An output carrying this tree makes its transaction unparseable on the reference.",
        "0008cd" + with05(G), 0),
      accept("ErgoTree", "p2pk-02-generator-v0-accept#1",
        "CONTROL: the same P2PK tree with 0x02. Round-trips to its own bytes.",
        "0008cd" + G, 0),
      reject("ErgoTree", "p2pk-05-generator-v0-sized-reject#2",
        "The same P2PK tree size-flagged (`08 23 08cd …`). A size-flagged tree degrades to unparsed only on a " +
        "ValidationException; this refusal is an IllegalArgumentException (wrapped in a SerializerException), so the " +
        "size bit does not save it and the tree is REJECTED, not kept unparsed." + Why05,
        "082308cd" + with05(G), 0),
      accept("ErgoTree", "p2pk-02-generator-v0-sized-accept#3",
        "CONTROL: the size-flagged P2PK tree with 0x02. Round-trips to its own bytes.",
        "082308cd" + G, 0),
      accept("ErgoTree", "decodepoint-coll-05-v3-accept#4",
        "`sigmaProp(decodePoint(<Coll[Byte] 05 ‖ X(g)>) == groupGenerator)`, size-flagged v3, the v6.0.8 compiler's " +
        "bytes. The 33 bytes travel as a Coll[Byte] constant, not as a group element, so the tree PARSES: an output " +
        "can carry it. Spending it is refused at evaluation (`decodePoint` raises `Invalid point encoding 0x5`): the " +
        "eval family `GroupElement.compressed_prefix` pins that half.",
        decodePointTree(with05(G)), 3))

    Map(
      OpConstant     -> envelope(OpConstant, constant),
      OpSigmaBoolean -> envelope(OpSigmaBoolean, sigmaBoolean),
      OpErgoTree     -> envelope(OpErgoTree, ergoTree))
  }

  def writeVectors(outDir: java.nio.file.Path): Unit =
    SpecExtract.writeStaging("AuthoredWireGroupElementPrefix", extract(), outDir)
}
