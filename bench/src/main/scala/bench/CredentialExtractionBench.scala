package bench

import java.util.concurrent.TimeUnit

import auth.CredentialExtraction
import org.openjdk.jmh.annotations.*
import org.openjdk.jmh.infra.Blackhole

/**
  * The `Authorization` fast path on one realistic header (`Bearer` + an 850-character JWT), against
  * the character-range scan it replaced. It runs on every request, over every character of the
  * token, so a profile of the service put it near 4% of CPU before it used lookup tables.
  *
  * {{{
  *   bench/Jmh/run -i 5 -wi 3 -f 1 .*CredentialExtractionBench.*
  * }}}
  */
@State(Scope.Benchmark)
@BenchmarkMode(Array(Mode.Throughput))
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3, time = 2)
@Measurement(iterations = 5, time = 2)
@Fork(1)
class CredentialExtractionBench {

  private val alphabet =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"

  private def segment(length: Int, seed: Long): String = {
    val random = new java.util.Random(seed)
    Array.fill(length)(alphabet.charAt(random.nextInt(alphabet.length))).mkString
  }

  // header.payload.signature, sized like an RS256 access token with a few claims
  private val header: String =
    "Bearer " + segment(36, 1) + "." + segment(330, 2) + "." + segment(342, 3)

  // Rejected at the last character, so the scan does all its work and copies nothing.
  private val rejected: String = header + " "

  @Benchmark
  def tables(blackhole: Blackhole): Unit =
    blackhole.consume(CredentialExtraction.parseToken68Credentials(header))

  @Benchmark
  def charRanges(blackhole: Blackhole): Unit =
    blackhole.consume(CredentialExtractionBench.reference(header))

  @Benchmark
  def tablesRejected(blackhole: Blackhole): Unit =
    blackhole.consume(CredentialExtraction.parseToken68Credentials(rejected))

  @Benchmark
  def charRangesRejected(blackhole: Blackhole): Unit =
    blackhole.consume(CredentialExtractionBench.reference(rejected))

}

object CredentialExtractionBench {

  // The fast path as it was before the lookup tables: a chain of range comparisons per character,
  // and both parts copied out before either is checked.
  private def isAlpha(character: Char): Boolean =
    (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')

  private def isDigit(character: Char): Boolean = character >= '0' && character <= '9'

  private def isTchar(character: Char): Boolean =
    isAlpha(character) || isDigit(character) || "!#$%&'*+-.^_`|~".indexOf(character.toInt) >= 0

  private def isToken68Char(character: Char): Boolean =
    isAlpha(character) || isDigit(
      character
    ) || character == '-' || character == '.' || character == '_' || character == '~' || character == '+' || character == '/'

  private def isToken(input: String): Boolean = input.nonEmpty && input.forall(isTchar)

  private def isToken68(input: String): Boolean = {
    var position = 0
    while (position < input.length && isToken68Char(input.charAt(position))) position += 1
    if (position == 0) false
    else {
      while (position < input.length && input.charAt(position) == '=') position += 1
      position == input.length
    }
  }

  def reference(raw: String): Option[(String, String)] = {
    val space = raw.indexOf(' ')
    if (space <= 0) None
    else {
      val scheme = raw.substring(0, space)
      val token  = raw.substring(space + 1)
      if (isToken(scheme) && isToken68(token)) Some((scheme, token)) else None
    }
  }

}
