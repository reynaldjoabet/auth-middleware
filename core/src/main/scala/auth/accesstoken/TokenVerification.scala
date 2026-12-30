package auth
package accesstoken

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.text.ParseException
import java.util.Base64

import scala.concurrent.duration.Duration
import scala.jdk.CollectionConverters.*

import com.github.benmanes.caffeine.cache.{Cache, Caffeine, Expiry}
import com.github.benmanes.caffeine.cache.stats.StatsCounter
import com.nimbusds.jose.{JOSEException, JOSEObjectType}
import com.nimbusds.jose.jwk.{JWKMatcher, JWKSelector}
import com.nimbusds.jose.jwk.source.{
  CachingJWKSetSource,
  JWKSource,
  JWKSourceBuilder,
  OutageTolerantJWKSetSource,
  RetryingJWKSetSource
}
import com.nimbusds.jose.proc.{
  BadJOSEException,
  JOSEObjectTypeVerifier,
  JWSVerificationKeySelector,
  SecurityContext
}
import com.nimbusds.jose.util.{DefaultResourceRetriever, ResourceRetriever}
import com.nimbusds.jose.util.events.EventListener
import com.nimbusds.jose.KeySourceException
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import com.nimbusds.jwt.proc.{DefaultJWTClaimsVerifier, DefaultJWTProcessor}
import com.nimbusds.oauth2.sdk.auth.X509CertificateConfirmation
import com.nimbusds.oauth2.sdk.dpop.JWKThumbprintConfirmation

/**
  * The framework-independent core of access-token validation: key sources, the Nimbus processor,
  * claims → [[AuthContext]], failure classification and the verified-token cache.
  *
  * Everything here is either pure or plain synchronous JVM code. The http4s/cats-effect
  * `AccessTokenValidator` in the http4s service and the ZIO validator (the `zio` module) wrap these
  * calls in their own effects, so the two make the same decisions by construction and differ only
  * in how they run them.
  */
object TokenVerification {

  /**
    * The JWKS-backed key source: cached, refreshed on a schedule ahead of expiry, retried, and
    * outage-tolerant. The listeners only report what each layer did (see `AuthTelemetry`); they
    * default to no-ops.
    */
  def keySource(
      accessTokenConfig: AccessTokenConfig,
      retriever: Option[ResourceRetriever] = None,
      cacheListener: EventListener[CachingJWKSetSource[SecurityContext], SecurityContext] = _ => (),
      retryListener: EventListener[RetryingJWKSetSource[SecurityContext], SecurityContext] = _ =>
        (),
      outageListener: EventListener[OutageTolerantJWKSetSource[SecurityContext], SecurityContext] =
        _ => ()
  ): JWKSource[SecurityContext] =
    JWKSourceBuilder
      .create[SecurityContext](
        accessTokenConfig.jwksUri.toURL,
        retriever.getOrElse(retrieverFor(accessTokenConfig))
      )
      .cache(
        accessTokenConfig.jwksCacheTtl.toMillis,
        accessTokenConfig.jwksRefreshTimeout.toMillis,
        cacheListener
      )
      // Scheduled: refresh in the background before expiry even on a quiet
      // node, rather than on whichever request happens to arrive late.
      .refreshAheadCache(JWKSourceBuilder.DEFAULT_REFRESH_AHEAD_TIME, true, cacheListener)
      .retrying(retryListener)
      .outageTolerant(accessTokenConfig.jwksOutageTtl.toMillis, outageListener)
      .build()

  /**
    * The HTTP retriever for `accessTokenConfig.jwksUri`, with its connect/read timeouts and size
    * limit.
    */
  def retrieverFor(accessTokenConfig: AccessTokenConfig): DefaultResourceRetriever =
    new DefaultResourceRetriever(
      accessTokenConfig.httpConnectTimeout.toMillis.toInt,
      accessTokenConfig.httpReadTimeout.toMillis.toInt,
      accessTokenConfig.jwksSizeLimitBytes
    )

  /**
    * Fetch the key set once through the full cache/retry stack, throwing an exception an operator
    * can act on if it cannot be fetched or is empty. Blocking.
    */
  def requireKeys(
      accessTokenConfig: AccessTokenConfig,
      keySource: JWKSource[SecurityContext]
  ): Unit = {
    val keys =
      try keySource.get(new JWKSelector(new JWKMatcher.Builder().build()), null)
      catch {
        case failure: Exception =>
          throw new IllegalStateException(
            s"Cannot fetch signing keys from ${accessTokenConfig.jwksUri} at startup; refusing to serve " +
              "without them",
            failure
          )
      }
    if (keys.isEmpty)
      throw new IllegalStateException(
        s"The key set at ${accessTokenConfig.jwksUri} contains no keys; refusing to serve without them"
      )
  }

  /**
    * Accepts a JOSE `typ` in `accepted`, compared as RFC 7515 §4.1.9 says media types are: ignoring
    * case, with the `application/` prefix optional. RFC 9068 §4 has a resource server accept both
    * `at+jwt` and `application/at+jwt`; a verbatim comparison would reject every token from an
    * authorization server that sends the long form.
    *
    * A token without `typ` is rejected: it cannot be told apart from an ID token or another JWT the
    * same issuer signs (RFC 8725 §3.11, RFC 9701 §8.1).
    */
  private[auth] def typeVerifier(
      accepted: Set[JOSEObjectType]
  ): JOSEObjectTypeVerifier[SecurityContext] = {
    def normalized(typ: String): String =
      typ.toLowerCase(java.util.Locale.ROOT).stripPrefix("application/")
    val names = accepted.map(objectType => normalized(objectType.getType))
    new JOSEObjectTypeVerifier[SecurityContext] {
      def verify(typ: JOSEObjectType, context: SecurityContext): Unit =
        Option(typ).map(objectType => normalized(objectType.getType)) match {
          case Some(name) if names.contains(name) => ()
          case Some(name)                         => throw new BadJOSEException(s"JOSE header typ $name not accepted")
          case None                               => throw new BadJOSEException("JOSE header typ missing")
        }
    }
  }

  /**
    * The Nimbus processor enforcing `accessTokenConfig`: JOSE `typ`, allowed algorithms, signature
    * against `keySource`, issuer, audience, required claims and lifetime (with clock skew).
    */
  def processor(
      accessTokenConfig: AccessTokenConfig,
      keySource: JWKSource[SecurityContext]
  ): DefaultJWTProcessor[SecurityContext] = {
    val processor = new DefaultJWTProcessor[SecurityContext]()
    processor.setJWSTypeVerifier(typeVerifier(accessTokenConfig.acceptedTokenTypes))
    processor.setJWSKeySelector(
      new JWSVerificationKeySelector[SecurityContext](
        accessTokenConfig.allowedAlgorithms.asJava,
        keySource
      )
    )
    // DefaultJWTClaimsVerifier checks exp / nbf (with clock-skew tolerance) and
    // the exact-match (iss) and required claims, plus the accepted audience.
    val claimsVerifier = new DefaultJWTClaimsVerifier[SecurityContext](
      Set(accessTokenConfig.audience).asJava,
      new JWTClaimsSet.Builder().issuer(accessTokenConfig.issuer).build(),
      accessTokenConfig.requiredClaims.asJava,
      null
    )
    claimsVerifier.setMaxClockSkew(accessTokenConfig.clockSkew.toSeconds.toInt)
    processor.setJWTClaimsSetVerifier(claimsVerifier)
    processor
  }

  /**
    * Parse and verify `token`. Throws Nimbus's exceptions (see [[failureOf]]). May block: the key
    * selector fetches the JWKS on a cold cache or an unknown `kid`.
    */
  def verify(processor: DefaultJWTProcessor[SecurityContext], token: String): JWTClaimsSet =
    processor.process(SignedJWT.parse(token), null)

  /**
    * The client-facing error for a verification failure, with internal detail for logs, or `None`
    * when the throwable is not a verification outcome (a bug, to be propagated).
    */
  def failureOf(error: Throwable): Option[(AuthError, String)] =
    error match {
      case failure: ParseException     => Some((AuthError.InvalidToken.Malformed, failure.getMessage))
      case failure: BadJOSEException   => Some((AuthError.InvalidToken.Rejected, failure.getMessage))
      case failure: KeySourceException =>
        Some((AuthError.ValidationUnavailable, failure.getMessage))
      case failure: JOSEException => Some((AuthError.InvalidToken.Rejected, failure.getMessage))
      case _                      => None
    }

  /**
    * Successfully verified tokens, keyed by [[tokenKey]] so raw tokens are never retained. Only the
    * signature/claims verification is cached — revocation runs every time. Each entry expires at
    * the earlier of the token's `exp` and `verifiedTokenCacheMaxTtl`. `None` when disabled.
    */
  def verifiedTokenCache(
      accessTokenConfig: AccessTokenConfig,
      stats: Option[StatsCounter]
  ): Option[Cache[String, AuthContext]] =
    Option.when(
      accessTokenConfig.verifiedTokenCacheMaxEntries > 0 && accessTokenConfig.verifiedTokenCacheMaxTtl > Duration.Zero
    ) {
      val maxTtlNanos = accessTokenConfig.verifiedTokenCacheMaxTtl.toNanos
      val sized       = Caffeine.newBuilder().maximumSize(accessTokenConfig.verifiedTokenCacheMaxEntries)
      stats
        .fold(sized)(statsCounter => sized.recordStats(() => statsCounter))
        .expireAfter(new Expiry[String, AuthContext] {
          def expireAfterCreate(key: String, context: AuthContext, now: Long): Long = {
            val remainingMillis = context.expiresAt.toEpochMilli - System.currentTimeMillis()
            math.max(0L, math.min(maxTtlNanos, remainingMillis * 1_000_000L))
          }
          def expireAfterUpdate(
              key: String,
              context: AuthContext,
              now: Long,
              currentDuration: Long
          ): Long = currentDuration
          def expireAfterRead(
              key: String,
              context: AuthContext,
              now: Long,
              currentDuration: Long
          ): Long = currentDuration
        })
        .build[String, AuthContext]()
    }

  /**
    * Cache key for a token: base64url(SHA-256(token)).
    */
  def tokenKey(token: String): String =
    Base64.getUrlEncoder.withoutPadding.encodeToString(
      MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.US_ASCII))
    )

  /**
    * The authenticated principal a verified claims set describes, or why it cannot be one. Pure and
    * deterministic in the claims, which is what makes the result safe to cache.
    */
  def contextOf(claims: JWTClaimsSet): Either[(AuthError, String), AuthContext] =
    for {
      // `sub` is required (RFC 9068 §2.2 — present even for client_credentials,
      // where it equals the client_id). Its presence is also enforced by
      // Nimbus via `accessTokenConfig.requiredClaims`.
      sub <- Option(claims.getSubject)
               .toRight((AuthError.InvalidToken.Rejected, "missing sub claim"))
      subject <- Subject
                   .either(sub)
                   .left
                   .map(validationMessage => (AuthError.InvalidToken.Rejected, validationMessage))
      tokenId <- Option(claims.getJWTID) match {
                   case None             => Right(None)
                   case Some(rawTokenId) =>
                     ReceivedJwtId.either(rawTokenId) match {
                       case Right(id)               => Right(Some(id))
                       case Left(validationMessage) =>
                         Left((AuthError.InvalidToken.Rejected, validationMessage))
                     }
                 }
      // `exp` is in the default requiredClaims, but that set is
      // operator-configurable — reject rather than NPE if it was relaxed.
      expiresAt <- Option(claims.getExpirationTime)
                     .map(_.toInstant)
                     .toRight((AuthError.InvalidToken.Rejected, "missing exp claim"))
      // Fail closed on a present-but-malformed cnf: never silently downgrade a
      // sender-constrained token to an unbound one.
      confirmation <- confirmationOf(claims) match {
                        case Confirmation.Unbound                  => Right(None)
                        case Confirmation.Bound(confirmationClaim) => Right(Some(confirmationClaim))
                        case Confirmation.Invalid(rejectionReason) =>
                          Left((AuthError.InvalidToken.Rejected, rejectionReason))
                      }
      // RFC 8693: a present-but-malformed act would hide who is acting on the
      // subject's behalf, so it fails the token, like a malformed cnf.
      actor <- Option(claims.getClaim("act")) match {
                 case None        => Right(None)
                 case Some(value) =>
                   Actor
                     .parse(value)
                     .map(Some(_))
                     .left
                     .map(rejectionReason => (AuthError.InvalidToken.Rejected, rejectionReason))
               }
      // RFC 9396: a malformed entry cannot be enforced, and skipping it could
      // let a route that requires a grant see a different one.
      details <- Option(claims.getClaim("authorization_details")) match {
                   case None        => Right(Nil)
                   case Some(value) =>
                     AuthorizationDetail
                       .parseAll(value)
                       .left
                       .map(rejectionReason => (AuthError.InvalidToken.Rejected, rejectionReason))
                 }
    } yield AuthContext(
      subject = subject,
      clientId = stringClaim(claims, "client_id")
        .orElse(stringClaim(claims, "azp"))
        .flatMap(ClientId.option),
      scopes = rawScopeTokens(claims).flatMap(ScopeToken.option).toSet,
      tokenId = tokenId,
      expiresAt = expiresAt,
      acr = stringClaim(claims, "acr").flatMap(Acr.option),
      authTime = dateClaim(claims, "auth_time"),
      confirmation = confirmation,
      claims = claims,
      actor = actor,
      authorizationDetails = details
    )

  /**
    * Read the `cnf` confirmation (Nimbus-parsed): `jkt` (DPoP, RFC 9449) or `x5t#S256` (mTLS, RFC
    * 8705). A present-but-malformed `cnf` is reported as [[Confirmation.Invalid]] so a broken
    * binding fails closed rather than silently downgrading to an unbound token. Enforcement of the
    * binding itself happens in the middleware, which has access to the request.
    */
  private def confirmationOf(claims: JWTClaimsSet): Confirmation = {
    val jkt = Option(JWKThumbprintConfirmation.parse(claims)).map(_.getValue.toString)
    val x5t = Option(X509CertificateConfirmation.parse(claims)).map(_.getValue.toString)
    (jkt, x5t) match {
      case (None, None)             => Confirmation.Unbound
      case (Some(rawTokenId), None) =>
        JwkThumbprint.option(rawTokenId) match {
          case Some(thumbprint) => Confirmation.Bound(ConfirmationClaim.DPoP(thumbprint))
          case None             => Confirmation.Invalid("cnf.jkt is not a valid base64url SHA-256 thumbprint")
        }
      case (None, Some(rawThumbprint)) =>
        CertificateThumbprint.option(rawThumbprint) match {
          case Some(thumbprint) => Confirmation.Bound(ConfirmationClaim.MutualTls(thumbprint))
          case None             =>
            Confirmation.Invalid("cnf.x5t#S256 is not a valid base64url SHA-256 thumbprint")
        }
      case (Some(_), Some(_)) => Confirmation.Invalid("cnf carries both jkt and x5t#S256")
    }
  }

  private def stringClaim(claims: JWTClaimsSet, name: String): Option[String] =
    claims.getClaim(name) match {
      case claimValue: String => Some(claimValue)
      case _                  => None
    }

  private def dateClaim(claims: JWTClaimsSet, name: String): Option[java.time.Instant] =
    try Option(claims.getDateClaim(name)).map(_.toInstant)
    catch { case _: ParseException => None }

  // Both forms seen in the wild: `scope` as a space-delimited string (RFC 9068)
  // and `scp` as a JSON string array (Okta, Microsoft Entra ID). Returns the
  // raw, unrefined candidates; `ScopeToken.option` refines each and drops malformed.
  private def rawScopeTokens(claims: JWTClaimsSet): List[String] =
    claims.getClaim("scope") match {
      case claimValue: String => claimValue.split(' ').iterator.filter(_.nonEmpty).toList
      case _                  =>
        claims.getClaim("scp") match {
          case claimValues: java.util.List[?] =>
            claimValues.asScala.collect { case claimValue: String => claimValue }.toList
          case _ => Nil
        }
    }

}
