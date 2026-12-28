package auth

/**
  * What the middleware still has to check about the sender of a valid token.
  */
enum SenderConstraint derives CanEqual {

  /**
    * A plain bearer token, and the policy accepts it.
    */
  case Accepted

  /**
    * A DPoP proof signed by the key with this thumbprint.
    */
  case Proof(jkt: JwkThumbprint)

  /**
    * The client certificate with this thumbprint.
    */
  case Certificate(x5tS256: CertificateThumbprint)

  /**
    * The token can't be accepted the way it was presented.
    */
  case Refused(error: AuthError, detail: String)

}

object SenderConstraint {

  /**
    * The whole scheme × binding matrix, for both services. The token's `cnf` claim decides, because
    * the authorization server put it there, and each binding allows one scheme: a DPoP-bound token
    * comes with the DPoP scheme (RFC 9449), a certificate-bound one with Bearer (RFC 8705). Keeping
    * it in one exhaustive match leaves no combination without a decision.
    */
  def of(
      context: AuthContext,
      scheme: CredentialExtraction.Scheme,
      policy: SenderConstraintPolicy
  ): SenderConstraint =
    (context.confirmation, scheme) match {
      case (Some(ConfirmationClaim.DPoP(jkt)), CredentialExtraction.Scheme.Dpop) => Proof(jkt)
      case (Some(ConfirmationClaim.DPoP(_)), CredentialExtraction.Scheme.Bearer) =>
        Refused(AuthError.InvalidToken.DpopBindingRequired, "DPoP-bound token presented as Bearer")
      case (Some(ConfirmationClaim.MutualTls(x5tS256)), CredentialExtraction.Scheme.Bearer) =>
        Certificate(x5tS256)
      case (Some(ConfirmationClaim.MutualTls(_)), CredentialExtraction.Scheme.Dpop) =>
        Refused(
          AuthError.InvalidToken.NotDpopBound,
          "mTLS-bound token (cnf.x5t#S256) presented with the DPoP scheme"
        )
      case (None, CredentialExtraction.Scheme.Dpop) =>
        Refused(
          AuthError.InvalidToken.NotDpopBound,
          "DPoP scheme with a token that carries no cnf binding"
        )
      case (None, CredentialExtraction.Scheme.Bearer) =>
        policy match {
          case SenderConstraintPolicy.EnforceWhenBound => Accepted
          case SenderConstraintPolicy.Required         =>
            Refused(
              AuthError.InvalidToken.SenderConstraintRequired,
              "bearer token without cnf binding"
            )
        }
    }

}
