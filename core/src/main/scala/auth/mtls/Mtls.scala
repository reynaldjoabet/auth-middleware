package auth
package mtls

import java.io.ByteArrayInputStream
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.cert.{CertificateException, CertificateFactory, X509Certificate}
import java.security.MessageDigest

import com.nimbusds.oauth2.sdk.auth.X509CertificateConfirmation

/**
  * Certificate-bound access tokens (RFC 8705 §3), without any HTTP library.
  */
object Mtls {

  /**
    * RFC 8705 thumbprint: base64url(SHA-256(DER-encoded certificate)), computed by the Nimbus SDK
    * (`X509CertUtils.computeSHA256Thumbprint`).
    */
  def thumbprint(cert: X509Certificate): String =
    X509CertificateConfirmation.of(cert).getValue.toString

  /**
    * Constant-time comparison of a presented certificate against `cnf.x5t#S256`. Fails closed
    * (returns false) if the certificate cannot be thumbprinted.
    */
  def matches(
      cert: X509Certificate,
      expectedX5tS256: CertificateThumbprint
  ): Boolean =
    Option(X509CertificateConfirmation.of(cert).getValue).exists { tp =>
      MessageDigest.isEqual(
        tp.toString.getBytes(StandardCharsets.US_ASCII),
        (expectedX5tS256.value: String).getBytes(StandardCharsets.US_ASCII)
      )
    }

  /**
    * The refusal for a certificate-bound token when nothing can supply client certificates.
    */
  val NoCertificateSource: (AuthError, String) = (
    AuthError.InvalidToken.CertificateBindingFailed,
    "certificate-bound token but no client certificate source is configured"
  )

  /**
    * RFC 8705 §3: the certificate `presented` on the connection must be the one the token is bound
    * to.
    */
  def verify(
      presented: Option[X509Certificate],
      expectedX5tS256: CertificateThumbprint
  ): Either[(AuthError, String), Unit] =
    presented match {
      case Some(cert) if matches(cert, expectedX5tS256) => Right(())
      case Some(_)                                      =>
        Left((AuthError.InvalidToken.CertificateBindingFailed, "certificate thumbprint mismatch"))
      case None =>
        Left((AuthError.InvalidToken.CertificateBindingFailed, "no client certificate presented"))
    }

  /**
    * The certificate in a header written by a proxy that ended the TLS connection: PEM,
    * URL-encoded. `None` when it isn't one, which fails closed.
    */
  def fromHeader(value: String): Option[X509Certificate] = urlDecode(value).flatMap(parsePem)

  private def urlDecode(value: String): Option[String] =
    try Some(URLDecoder.decode(value, StandardCharsets.UTF_8))
    catch { case _: IllegalArgumentException => None }

  private[auth] def parsePem(pem: String): Option[X509Certificate] =
    try
      CertificateFactory
        .getInstance("X.509")
        .generateCertificate(
          new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8))
        ) match {
        case certificate: X509Certificate => Some(certificate)
        case _                            => None
      }
    catch { case _: CertificateException => None }

}
