package auth

/**
  * Stable, low-cardinality code for an authentication outcome, used as the audit decision. Bounded
  * by construction — never includes claim values.
  */
private[auth] def outcomeCode(authError: AuthError): String =
  authError match {
    case AuthError.MissingToken                      => "missing_token"
    case _: AuthError.InvalidRequest                 => "invalid_request"
    case _: AuthError.InvalidToken                   => "invalid_token"
    case _: AuthError.InvalidDpopProof               => "invalid_dpop_proof"
    case _: AuthError.UseDpopNonce                   => "use_dpop_nonce"
    case _: AuthError.InsufficientScope              => "insufficient_scope"
    case _: AuthError.InsufficientUserAuthentication =>
      "insufficient_user_authentication"
    case AuthError.AccessDenied          => "access_denied"
    case AuthError.ValidationUnavailable => "validation_unavailable"
  }
