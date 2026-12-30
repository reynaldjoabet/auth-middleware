package auth
package dpop

import java.nio.charset.StandardCharsets
import java.util.Base64

import cats.effect.kernel.Resource
import cats.effect.IO
import cats.syntax.all.*

import auth.dpop.{DpopNonceValidator, NonceValidationResult}
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.Cipher
import javax.crypto.SecretKey
import org.http4s.Status

/**
  * The [[dpop.DpopNonceValidator]] API across its two implementation families. For
  * [[dpop.DpopNonceValidator.stateless]] (Duende's `DefaultDPoPNonceValidator`: an
  * AES-GCM-encrypted server timestamp, validated by decrypt + freshness check): the multi-node
  * property (any holder of the key validates any node's nonce), key rotation, rejection of
  * foreign/tampered/expired values, and the middleware handshake. For
  * [[dpop.DpopNonceValidator.fromStore]]: the single-use adaptation of a [[dpop.DpopNonceStore]].
  * The store-backed middleware handshake lives in [[DpopNonceStoreSpec]].
  */
class DpopNonceValidatorSpec extends DpopBaseSuite {

  import NonceValidationResult as NonceStatus
  import TestTokens.*

  private def newStore: IO[DpopNonceValidator[IO]] =
    DpopNonceValidator
      .randomKey[IO]
      .flatMap(DpopNonceValidator.stateless[IO](_))

  test(
    "fromStore semantics: absent → Missing, unknown → Invalid, minted → Valid exactly once"
  ) {
    for {
      dpopNonceValidator          <- DpopNonceValidator.inMemory[IO]()
      missing                     <- dpopNonceValidator.validateNonce(None)
      unknown                     <- dpopNonceValidator.validateNonce(Some("nope"))
      nonce                       <- dpopNonceValidator.createNonce
      firstNonceValidationResult  <- dpopNonceValidator.validateNonce(Some(nonce.value: String))
      secondNonceValidationResult <- dpopNonceValidator.validateNonce(Some(nonce.value: String))
    } yield {
      assertEquals(missing, NonceValidationResult.Missing)
      assertEquals(unknown, NonceValidationResult.Invalid)
      assertEquals(firstNonceValidationResult, NonceValidationResult.Valid)
      assertEquals(secondNonceValidationResult, NonceValidationResult.Invalid)
    }
  }

  test("an absent nonce claim is Missing") {
    for {
      dpopNonceValidator    <- newStore
      nonceValidationResult <- dpopNonceValidator.validateNonce(None)
    } yield assertEquals(nonceValidationResult, NonceStatus.Missing)
  }

  test("createNonce → validateNonce round-trips") {
    for {
      dpopNonceValidator <- newStore
      nonce              <- dpopNonceValidator.createNonce
      status             <- dpopNonceValidator.validateNonce(Some(nonce.value: String))
    } yield assertEquals(status, NonceStatus.Valid)
  }

  test(
    "multi-node: a nonce minted by one store validates on another sharing the key"
  ) {
    for {
      key    <- DpopNonceValidator.randomKey[IO]
      nodeA  <- DpopNonceValidator.stateless[IO](key)
      nodeB  <- DpopNonceValidator.stateless[IO](key)
      nonce  <- nodeA.createNonce
      status <- nodeB.validateNonce(Some(nonce.value: String))
    } yield assertEquals(status, NonceStatus.Valid)
  }

  test("a nonce from a different key is unacceptable") {
    for {
      ours    <- newStore
      theirs  <- newStore
      foreign <- theirs.createNonce
      status  <- ours.validateNonce(Some(foreign.value: String))
    } yield assertEquals(status, NonceStatus.Invalid)
  }

  test(
    "key rotation: a nonce minted under the retired key stays valid while it is in previousKeys"
  ) {
    for {
      oldKey                    <- DpopNonceValidator.randomKey[IO]
      newKey                    <- DpopNonceValidator.randomKey[IO]
      before                    <- DpopNonceValidator.stateless[IO](oldKey)
      nonce                     <- before.createNonce
      rotatedDpopNonceValidator <- DpopNonceValidator
                                     .stateless[IO](newKey, previousKeys = List(oldKey))
      dropped                       <- DpopNonceValidator.stateless[IO](newKey)
      graced                        <- rotatedDpopNonceValidator.validateNonce(Some(nonce.value: String))
      rejectedNonceValidationResult <- dropped.validateNonce(Some(nonce.value: String))
    } yield {
      assertEquals(graced, NonceStatus.Valid)
      assertEquals(rejectedNonceValidationResult, NonceStatus.Invalid)
    }
  }

  test("flipping a bit anywhere in a nonce (IV, ciphertext or tag) fails the AEAD tag check") {
    // Tamper with the decoded bytes, not the base64url text: the text's last
    // character carries padding bits the decoder ignores, so editing it leaves
    // the bytes unchanged for 1 nonce in 16 — which is not a tamper at all.
    for {
      dpopNonceValidator <- newStore
      nonce              <- dpopNonceValidator.createNonce
      bytes               = Base64.getUrlDecoder.decode(nonce.value: String)
      tampered            = bytes.indices.toList.map { byteIndex =>
                   val copy = bytes.clone()
                   copy(byteIndex) = (copy(byteIndex) ^ 1).toByte
                   Base64.getUrlEncoder.withoutPadding.encodeToString(copy)
                 }
      nonceValidationResults <-
        tampered.traverse(tamperedNonce => dpopNonceValidator.validateNonce(Some(tamperedNonce)))
    } yield {
      assertEquals(nonceValidationResults.size, bytes.length)
      assertEquals(nonceValidationResults.distinct, List(NonceStatus.Invalid))
    }
  }

  test(
    "purpose binding: same-key ciphertext without the nonce AAD is Invalid (Duende DataProtector purpose)"
  ) {
    for {
      key                <- DpopNonceValidator.randomKey[IO]
      dpopNonceValidator <- DpopNonceValidator.stateless[IO](key)
      now                <- IO.realTime.map(_.toSeconds)
      foreignPurpose     <- IO(encryptTimestamp(key, now, aad = None))
      status             <- dpopNonceValidator.validateNonce(Some(foreignPurpose))
    } yield assertEquals(status, NonceStatus.Invalid)
  }

  test("garbage and empty values are unacceptable") {
    for {
      dpopNonceValidator <- newStore
      garbage            <- dpopNonceValidator.validateNonce(Some("not-a-nonce"))
      empty              <- dpopNonceValidator.validateNonce(Some(""))
      tooLong            <- dpopNonceValidator.validateNonce(Some("x" * 1024))
    } yield {
      assertEquals(garbage, NonceStatus.Invalid)
      assertEquals(empty, NonceStatus.Invalid)
      assertEquals(tooLong, NonceStatus.Invalid)
    }
  }

  test("a nonce older than its lifetime is unacceptable") {
    for {
      key                <- DpopNonceValidator.randomKey[IO]
      dpopNonceValidator <- DpopNonceValidator.stateless[IO](key)
      now                <- IO.realTime.map(_.toSeconds)
      stale              <- IO(encryptTimestamp(key, now - 3600))
      status             <- dpopNonceValidator.validateNonce(Some(stale))
    } yield assertEquals(status, NonceStatus.Invalid)
  }

  test("a nonce from the future beyond the forward skew is unacceptable") {
    for {
      key                <- DpopNonceValidator.randomKey[IO]
      dpopNonceValidator <- DpopNonceValidator.stateless[IO](key)
      now                <- IO.realTime.map(_.toSeconds)
      future             <- IO(encryptTimestamp(key, now + 3600))
      status             <- dpopNonceValidator.validateNonce(Some(future))
    } yield assertEquals(status, NonceStatus.Invalid)
  }

  test(
    "trade-off vs inMemory: a stateless nonce is reusable within its lifetime (freshness proof, not single-use)"
  ) {
    for {
      dpopNonceValidator          <- newStore
      nonce                       <- dpopNonceValidator.createNonce
      firstNonceValidationResult  <- dpopNonceValidator.validateNonce(Some(nonce.value: String))
      secondNonceValidationResult <- dpopNonceValidator.validateNonce(Some(nonce.value: String))
    } yield {
      assertEquals(firstNonceValidationResult, NonceStatus.Valid)
      assertEquals(secondNonceValidationResult, NonceStatus.Valid)
    }
  }

  // ── through the middleware ────────────────────────────────────────────────

  private def statelessApp(
      shared: Option[SecretKey] = None
  ): Resource[IO, org.http4s.HttpApp[IO]] =
    Resource
      .eval(shared.fold(DpopNonceValidator.randomKey[IO])(IO.pure))
      .flatMap(key => Resource.eval(DpopNonceValidator.stateless[IO](key)))
      .flatMap(store => app(dpopNonceValidator = Some(store)))

  test("middleware: proof without a nonce is challenged, retry succeeds") {
    val token = sign(dpopBoundClaims())
    statelessApp().use { app =>
      for {
        first <- app.run(
                   dpopRequest(token, dpopProof("GET", accountsUri.renderString, token))
                 )
        _ = assertEquals(first.status, Status.Unauthorized)
        _ = assert(
              challengeOf(first).contains("""error="use_dpop_nonce""""),
              challengeOf(first)
            )
        nonce   = nonceOf(first)
        _       = assert(nonce.nonEmpty, "no DPoP-Nonce header issued")
        second <- app.run(
                    dpopRequest(
                      token,
                      dpopProof(
                        "GET",
                        accountsUri.renderString,
                        token,
                        nonce = Some(nonce)
                      )
                    )
                  )
      } yield assertEquals(second.status, Status.Ok)
    }
  }

  test(
    "middleware, multi-node: a nonce issued by one node is accepted by another (no shared store)"
  ) {
    val token = sign(dpopBoundClaims())
    val nodes = for {
      key           <- Resource.eval(DpopNonceValidator.randomKey[IO])
      issuerNode    <- Resource.eval(DpopNonceValidator.stateless[IO](key))
      validatorNode <- statelessApp(shared = Some(key))
    } yield (issuerNode, validatorNode)

    nodes.use { case (issuerDpopNonceValidator, app) =>
      issuerDpopNonceValidator.createNonce.flatMap { nonce =>
        app
          .run(
            dpopRequest(
              token,
              dpopProof(
                "GET",
                accountsUri.renderString,
                token,
                nonce = Some(nonce.value: String)
              )
            )
          )
          .map(response => assertEquals(response.status, Status.Ok))
      }
    }
  }

  /**
    * Encrypt an arbitrary epoch-second exactly as the validator does (including the purpose AAD),
    * to craft expired / future nonces without clock control. Pass `aad = None` to simulate
    * ciphertext minted for a different purpose under the same key.
    */
  private def encryptTimestamp(
      key: SecretKey,
      epochSeconds: Long,
      aad: Option[String] = Some("auth.dpop.nonce")
  ): String = {
    val iv = new Array[Byte](12)
    new java.security.SecureRandom().nextBytes(iv)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv))
    aad.foreach(associatedData =>
      cipher.updateAAD(associatedData.getBytes(StandardCharsets.US_ASCII))
    )
    val ciphertext = cipher.doFinal(
      epochSeconds.toString.getBytes(StandardCharsets.US_ASCII)
    )
    val out = new Array[Byte](iv.length + ciphertext.length)
    System.arraycopy(iv, 0, out, 0, iv.length)
    System.arraycopy(ciphertext, 0, out, iv.length, ciphertext.length)
    Base64.getUrlEncoder.withoutPadding.encodeToString(out)
  }

}
