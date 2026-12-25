package auth
package dpop

/**
  * Outcome of checking the `nonce` claim of a DPoP proof — mirrors Duende's
  * `NonceValidationResult`. [[Missing]] and [[Invalid]] both end in a `use_dpop_nonce` challenge
  * carrying a fresh `DPoP-Nonce`; they are separate so operators can tell a client that has not
  * started the handshake from one presenting stale or forged values.
  */
enum NonceValidationResult derives CanEqual {

  case Valid
  case Missing // proof carries no nonce claim
  case Invalid // unknown, expired, already used, or minted under a foreign key

}
