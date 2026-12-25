package auth
package mtls

import java.security.cert.X509Certificate

import cats.effect.Sync

import org.http4s.server.ServerRequestKeys
import org.http4s.Request
import org.typelevel.ci.*

/**
  * Source of the TLS client certificate for mutual-TLS certificate-bound access tokens (RFC 8705
  * §3). The middleware compares the certificate's SHA-256 thumbprint against the token's
  * `cnf.x5t#S256` confirmation claim.
  */
trait ClientCertificates[F[_]] {
  def extract(req: Request[F]): F[Option[X509Certificate]]
}

object ClientCertificates {

  /**
    * Read the client certificate from the TLS session — use this when this service terminates TLS
    * itself (e.g. Ember/Blaze with `wantClientAuth`).
    */
  def fromTlsSession[F[_]: Sync]: ClientCertificates[F] =
    new ClientCertificates[F] {
      def extract(req: Request[F]): F[Option[X509Certificate]] =
        Sync[F].delay(
          req.attributes
            .lookup(ServerRequestKeys.SecureSession)
            .flatten
            .flatMap(_.X509Certificate.headOption)
        )
    }

  /**
    * Read a URL-encoded PEM client certificate from a header set by a TLS-terminating reverse proxy
    * (e.g. nginx `$ssl_client_escaped_cert`, HAProxy in `deploy/haproxy`).
    *
    * The header is read only when the request's TCP peer, the proxy itself, is inside one of
    * `trustedProxies` (CIDR blocks, RFC 4632). From any other peer it is ignored, as if absent, so
    * a certificate-bound token fails closed. Otherwise anyone who can reach the service around the
    * proxy, or through a second proxy that passes headers on, could satisfy certificate binding by
    * sending the stolen token's certificate, which is public, in the header themselves.
    *
    * The proxy must still delete any client-supplied copy of the header: the peer check proves the
    * request came through the proxy, not that the proxy wrote the header.
    *
    * An unparseable value is treated as no certificate, which also fails closed.
    */
  def fromForwardedHeader[F[_]: Sync](
      trustedProxies: TrustedProxies,
      headerName: CIString = ci"X-Forwarded-Client-Cert"
  ): ClientCertificates[F] = {
    require(
      trustedProxies.nonEmpty,
      "a forwarded client-certificate header needs the proxies it may come from"
    )
    new ClientCertificates[F] {
      def extract(req: Request[F]): F[Option[X509Certificate]] =
        Sync[F].delay(
          if (!req.remote.exists(peer => trustedProxies.contains(peer.host.toInetAddress))) None
          else
            req.headers
              .get(headerName)
              .map(_.head.value)
              .flatMap(Mtls.fromHeader)
        )
    }
  }

}
