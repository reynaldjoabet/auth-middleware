package auth
package mtls

import java.security.cert.X509Certificate

import zio.http.Request

/**
  * Where the client certificate for a certificate-bound token (RFC 8705 §3) comes from.
  */
trait ClientCertificates {
  def extract(request: Request): Option[X509Certificate]
}

object ClientCertificates {

  /**
    * A URL-encoded PEM certificate in a header set by the proxy that ends the TLS connection.
    *
    * Read only when the connection itself comes from one of `proxies`. From any other peer the
    * header is ignored, so a certificate-bound token is refused: a certificate is public, and
    * anyone who reaches the service around the proxy could send the one that belongs to a stolen
    * token. The proxy must still delete a copy of the header that the client sent.
    */
  def fromForwardedHeader(proxies: TrustedProxies, header: String): ClientCertificates =
    request =>
      if (request.remoteAddress.exists(proxies.contains))
        request.headers.rawHeaders(header).headOption.flatMap(Mtls.fromHeader)
      else None

}
