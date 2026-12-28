package auth
package dpop

import java.nio.charset.StandardCharsets
import java.security.{GeneralSecurityException, SecureRandom}
import java.time.Instant
import java.util.Base64

import scala.concurrent.duration.*

import javax.crypto.{Cipher, KeyGenerator, SecretKey}
import javax.crypto.spec.GCMParameterSpec

/**
  * Nonces that need no store: each one is the time it was made, encrypted with AES-GCM, so any node
  * with the key can check it. Both services use this format, so a nonce from one is valid at the
  * other when they share the key.
  *
  * @param key
  *   makes new nonces
  * @param previousKeys
  *   retired keys, still accepted while rotating
  * @param lifetime
  *   how long a nonce stays acceptable
  * @param forwardSkew
  *   how far in the future a nonce may appear to be made; the clock is another server's, so small
  */
final class StatelessNonces(
    key: SecretKey,
    previousKeys: List[SecretKey] = Nil,
    lifetime: FiniteDuration = 5.minutes,
    forwardSkew: FiniteDuration = 5.seconds
) {

  import StatelessNonces.*

  private val random       = new SecureRandom()
  private val acceptedKeys = key :: previousKeys

  def create(now: Instant): DpopNonce = {
    val iv = new Array[Byte](IvBytes)
    random.nextBytes(iv)
    val cipher = Cipher.getInstance(Transformation)
    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TagBits, iv))
    cipher.updateAAD(AssociatedData)
    val sealedTime =
      cipher.doFinal(now.getEpochSecond.toString.getBytes(StandardCharsets.US_ASCII))
    // base64url of 12 + ~26 bytes is about 51 characters, inside DpopNonce's rule.
    DpopNonce.assume(Base64.getUrlEncoder.withoutPadding.encodeToString(iv ++ sealedTime))
  }

  def check(presented: Option[String], now: Instant): NonceValidationResult =
    presented match {
      case None        => NonceValidationResult.Missing
      case Some(value) =>
        if (acceptedAge(value, now).isDefined) NonceValidationResult.Valid
        else NonceValidationResult.Invalid
    }

  /**
    * The nonce to send with an answer, if the client needs a new one. It keeps the nonce it
    * presented for the first half of the lifetime (RFC 9449 §8.2: a client uses its nonce until the
    * server supplies another). From then on, and when it presented none that [[check]] accepts, it
    * gets a new one. A client that calls at least once in every half lifetime is therefore never
    * refused for an expired nonce.
    *
    * Half is our choice; the RFC leaves the moment to the server.
    */
  def next(presented: Option[String], now: Instant): Option[DpopNonce] = {
    val keeps = presented.flatMap(acceptedAge(_, now)).exists(_ * 2 < lifetime.toSeconds)
    if (keeps) None else Some(create(now))
  }

  // Seconds since the nonce was made, slightly negative when another node's clock
  // is ahead. `None` unless it is one of ours and still acceptable.
  private def acceptedAge(value: String, now: Instant): Option[Long] =
    decode(value)
      .flatMap(in =>
        acceptedKeys.iterator.map(decrypt(_, in)).collectFirst { case Some(seconds) => seconds }
      )
      .map(now.getEpochSecond - _)
      .filter(age => age <= lifetime.toSeconds && -age <= forwardSkew.toSeconds)

}

object StatelessNonces {

  private val Transformation = "AES/GCM/NoPadding"
  private val TagBits        = 128
  private val IvBytes        = 12
  private val MaxLength      = 512

  /**
    * Authenticated with every nonce, so that a ciphertext made with the same key for another
    * purpose never verifies as a nonce.
    */
  private val AssociatedData = "auth.dpop.nonce".getBytes(StandardCharsets.US_ASCII)

  /**
    * A fresh 256-bit key, for one node only: no other node can check its nonces, and they die with
    * the process.
    */
  def randomKey(): SecretKey = {
    val generator = KeyGenerator.getInstance("AES")
    generator.init(256)
    generator.generateKey()
  }

  private def decode(value: String): Option[Array[Byte]] =
    if (value.length > MaxLength) None
    else
      try Some(Base64.getUrlDecoder.decode(value)).filter(_.length > IvBytes)
      catch { case _: IllegalArgumentException => None }

  // `None` for a forged nonce or one made with another key: the tag doesn't match.
  private def decrypt(key: SecretKey, in: Array[Byte]): Option[Long] =
    try {
      val cipher = Cipher.getInstance(Transformation)
      cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TagBits, in, 0, IvBytes))
      cipher.updateAAD(AssociatedData)
      val plaintext = cipher.doFinal(in, IvBytes, in.length - IvBytes)
      new String(plaintext, StandardCharsets.US_ASCII).toLongOption
    } catch { case _: GeneralSecurityException => None }

}
