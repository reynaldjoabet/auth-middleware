package auth
package dpop

import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.text.ParseException

import scala.concurrent.duration.FiniteDuration
import scala.jdk.CollectionConverters.*

import com.nimbusds.jose.{JOSEException, JWSAlgorithm}
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.oauth2.sdk.dpop.verifiers.{
  AccessTokenValidationException,
  DPoPIssuer,
  DPoPProtectedResourceRequestVerifier,
  InvalidDPoPProofException
}
import com.nimbusds.oauth2.sdk.dpop.JWKThumbprintConfirmation
import com.nimbusds.oauth2.sdk.token.DPoPAccessToken
import com.nimbusds.openid.connect.sdk.Nonce

/**
  * A DPoP proof that parses as a signed JWT. Nothing in it is trusted until [[DpopProofs.verify]].
  */
final class DpopProof private[dpop] (private[dpop] val jwt: SignedJWT) {

  /**
    * The `nonce` claim, unverified: a value to look up, which the nonce check authenticates.
    */
  def nonce: Option[String] = claim(_.getStringClaim("nonce"))

  private[dpop] def jti: Option[String] = claim(_.getJWTID)

  private def claim(read: com.nimbusds.jwt.JWTClaimsSet => String): Option[String] =
    try Option(read(jwt.getJWTClaimsSet)).filter(_.nonEmpty)
    catch { case _: ParseException => None }

}

/**
  * The DPoP proof rules (RFC 9449) without any effect system or HTTP library. The http4s and ZIO
  * services both run a proof through these steps, so they accept and reject the same ones:
  *
  *   1. [[parse]] the `DPoP` header
  *   1. when nonces are required, check [[DpopProof.nonce]] and pass the answer to [[nonceOutcome]]
  *   1. [[verify]] signature, key binding, `htm`, `htu`, `iat` and `ath`
  *   1. spend the key [[verify]] returns in a single-use store, for [[retention]]
  *
  * Only a proof that passes [[verify]] reaches the store, so a forged one can't use up a client's
  * `jti`.
  *
  * A refusal is the error for the client and a detail for the logs.
  */
final class DpopProofs(config: DpopConfig) {

  val algorithms: Set[JWSAlgorithm] = config.allowedAlgorithms

  /**
    * The value of `algs` in a `WWW-Authenticate: DPoP` challenge.
    */
  val advertisedAlgorithms: String = algorithms.toSeq.map(_.getName).sorted.mkString(" ")

  /**
    * How long a spent `jti` is remembered: as long as its proof could still be accepted, which is
    * the maximum age plus the clock skew.
    */
  val retention: FiniteDuration = config.proofMaxAge + config.clockSkew

  // Nimbus changes the algorithm set (retainAll) while it is constructed, so it
  // needs a mutable one. `null` for the single-use checker: Nimbus would call it
  // synchronously, while the stores are effects that run after this.
  private val nimbus = new DPoPProtectedResourceRequestVerifier(
    new java.util.LinkedHashSet[JWSAlgorithm](config.allowedAlgorithms.asJava),
    config.clockSkew.toSeconds,
    config.proofMaxAge.toSeconds,
    null
  )

  /**
    * @param headers
    *   every `DPoP` header value on the request; exactly one is allowed (RFC 9449 §4.3)
    */
  def parse(headers: List[String]): Either[(AuthError, String), DpopProof] =
    headers match {
      case Nil         => Left((AuthError.InvalidDpopProof.Missing, "no DPoP header on request"))
      case _ :: _ :: _ =>
        Left((AuthError.InvalidDpopProof.Malformed, "multiple DPoP headers on request"))
      case raw :: Nil if raw.length > config.maxProofLength =>
        Left((AuthError.InvalidDpopProof.Malformed, s"proof length ${raw.length}"))
      case raw :: Nil =>
        try Right(new DpopProof(SignedJWT.parse(raw)))
        catch { case failure: ParseException => malformed(failure) }
    }

  /**
    * What a nonce check means for the proof: `Right` is the nonce to pass to [[verify]], `Left` the
    * reason, for the logs, to answer with a `use_dpop_nonce` challenge.
    */
  def nonceOutcome(
      presented: Option[String],
      nonceValidationResult: NonceValidationResult
  ): Either[String, String] =
    (presented, nonceValidationResult) match {
      case (Some(value), NonceValidationResult.Valid) => Right(value)
      // No implementation may accept an absent nonce.
      case (None, NonceValidationResult.Valid) =>
        Left("validator accepted an absent nonce; re-challenging")
      case (_, NonceValidationResult.Missing) => Left("proof carries no nonce; issued challenge")
      case (_, NonceValidationResult.Invalid) =>
        Left("nonce unknown, expired or already used; issued challenge")
    }

  /**
    * Verifies the proof against this request, the access token and the key the token is bound to.
    *
    * @param scheme
    *   the request's scheme if it names one; without it, `https` (see [[DpopConfig.assumeTls]])
    * @param authority
    *   from the request target or the `Host` header
    * @param nonce
    *   the nonce already accepted for this proof, when nonces are required
    * @return
    *   the key under which to spend the proof's `jti`
    */
  def verify(
      proof: DpopProof,
      method: String,
      scheme: Option[String],
      authority: Option[String],
      path: String,
      accessToken: String,
      boundTo: JwkThumbprint,
      nonce: Option[String]
  ): Either[(AuthError, String), String] =
    for {
      uri <- requestUri(scheme, authority, path)
      _   <- check(proof, method, uri, accessToken, boundTo, nonce)
      jti <- proof.jti.toRight((AuthError.InvalidDpopProof.Malformed, "proof carries no jti"))
    } yield DpopProofs.jtiKey(boundTo.value, jti)

  private def check(
      proof: DpopProof,
      method: String,
      uri: URI,
      accessToken: String,
      boundTo: JwkThumbprint,
      nonce: Option[String]
  ): Either[(AuthError, String), Unit] =
    try {
      nimbus.verify(
        method,
        uri,
        new DPoPIssuer(boundTo.value: String),
        proof.jwt,
        new DPoPAccessToken(accessToken),
        new JWKThumbprintConfirmation(new Base64URL(boundTo.value: String)),
        nonce.map(new Nonce(_)).orNull
      )
      Right(())
    } catch {
      case failure: ParseException => malformed(failure)
      // InvalidDPoPNonceException extends InvalidDPoPProofException.
      case failure: InvalidDPoPProofException      => rejected(failure, "invalid DPoP proof")
      case failure: AccessTokenValidationException =>
        rejected(failure, "access token binding failed")
      case failure: JOSEException => rejected(failure, "JOSE error")
    }

  // The URI for the `htu` comparison. Nimbus strips a query or fragment itself.
  private def requestUri(
      scheme: Option[String],
      authority: Option[String],
      path: String
  ): Either[(AuthError, String), URI] = {
    val name = scheme.getOrElse(if (config.assumeTls) "https" else "http")
    try Right(URI.create(s"$name://${authority.getOrElse("")}${if (path.isEmpty) "/" else path}"))
    catch {
      case _: IllegalArgumentException =>
        Left((AuthError.InvalidDpopProof.Rejected, "the request has no usable URI"))
    }
  }

  private def malformed(error: ParseException): Left[(AuthError, String), Nothing] =
    Left((AuthError.InvalidDpopProof.Malformed, Option(error.getMessage).getOrElse("parse error")))

  private def rejected(error: Exception, default: String): Left[(AuthError, String), Nothing] =
    Left((AuthError.InvalidDpopProof.Rejected, Option(error.getMessage).getOrElse(default)))

}

object DpopProofs {

  /**
    * Store key for a spent jti: base64url(SHA-256(thumbprint + " " + jti)). Both parts are
    * client-influenced, so hashing gives a fixed-length, injection-safe key; the thumbprint is
    * base64url (no space), so the separator keeps distinct pairs from colliding. The thumbprint is
    * part of it so that one client can't spend another's jti.
    */
  private[auth] def jtiKey(thumbprint: String, jti: String): String =
    Base64URL
      .encode(
        MessageDigest
          .getInstance("SHA-256")
          .digest((thumbprint + " " + jti).getBytes(StandardCharsets.UTF_8))
      )
      .toString

}
