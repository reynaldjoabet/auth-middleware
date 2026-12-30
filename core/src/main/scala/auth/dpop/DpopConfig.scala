package auth
package dpop

import scala.concurrent.duration.*

import com.nimbusds.jose.JWSAlgorithm

/**
  * Configuration for DPoP proof validation (RFC 9449).
  *
  * @param allowedAlgorithms
  *   permitted proof signature algorithms. Must be from the EC or RSA family: the Nimbus DPoP
  *   verifier supports those only (notably NOT EdDSA). The default (ES256, PS256) matches the FAPI
  *   2.0 profile minus EdDSA.
  * @param proofMaxAge
  *   how far in the past a proof's `iat` may lie. Proofs are meant to be minted per request, so
  *   keep this tight.
  * @param clockSkew
  *   tolerated clock difference for the `iat` checks
  * @param maxProofLength
  *   hard upper bound on the proof JWT, to bound parsing work
  * @param assumeTls
  *   when the request URI carries no scheme (TLS terminated by a proxy), assume `https` when
  *   reconstructing the request URI for the `htu` check
  */
final case class DpopConfig(
    allowedAlgorithms: Set[JWSAlgorithm] = Set(JWSAlgorithm.ES256, JWSAlgorithm.PS256),
    proofMaxAge: FiniteDuration = 60.seconds,
    clockSkew: FiniteDuration = 30.seconds,
    maxProofLength: Int = 4096,
    assumeTls: Boolean = true
) {

  require(
    allowedAlgorithms.nonEmpty,
    "at least one DPoP algorithm must be allowed"
  )
  require(
    allowedAlgorithms.forall(algorithm =>
      JWSAlgorithm.Family.EC.contains(algorithm) || JWSAlgorithm.Family.RSA.contains(algorithm)
    ),
    "DPoP proof algorithms must be from the EC or RSA family; the Nimbus DPoP " +
      "verifier supports neither EdDSA nor HMAC (RFC 9449 §4.2 asymmetric only)"
  )
  require(proofMaxAge > Duration.Zero, "proofMaxAge must be positive")
  require(maxProofLength > 0, "maxProofLength must be positive")

}
