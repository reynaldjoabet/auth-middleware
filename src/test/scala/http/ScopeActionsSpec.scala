package http.actions

import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage

import scala.jdk.CollectionConverters.*

import auth.{FeatureChecker, Principal, SecurityAttrs}
import auth.annotation.{RequireAnyScope, RequireScope}
import com.nimbusds.jwt.JWTClaimsSet
import munit.FunSuite
import play.mvc.{Action, Http, Result, Results}

/**
  * Exercises [[ScopeCheckAction]] (ALL semantics) and [[AnyScopeCheckAction]] (ANY semantics)
  * against hand-built requests, asserting the RFC 6750/9470 challenge shapes the middleware
  * promises.
  */
class ScopeActionsSpec extends FunSuite {

  // ── carriers: the annotation instances under test ──────────────────────
  @RequireScope(Array("billing.invoices.read"))
  private class SingleCarrier

  @RequireScope(Array("billing.invoices.read", "audit.events.read"))
  private class AllCarrier

  @RequireScope(
    value = Array("reports.exports.read"),
    requireUserIdentity = false
  )
  private class MachineCarrier

  @RequireScope(
    value = Array("billing.invoices.read"),
    requiredFeature = "invoicing"
  )
  private class GatedCarrier

  @RequireAnyScope(Array("billing.invoices.read", "billing.invoices.manage"))
  private class AnyCarrier

  @RequireAnyScope(Array())
  private class EmptyAnyCarrier

  private val okDelegate: Action[?] = new Action.Simple {
    override def call(httpRequest: Http.Request): CompletionStage[Result] =
      CompletableFuture.completedFuture(Results.ok("through"))
  }

  private val noFeatures: FeatureChecker = (_, _) => false

  private def scopeAction(
      carrier: Class[?],
      features: FeatureChecker = noFeatures
  ): ScopeCheckAction = {
    val action = new ScopeCheckAction(features)
    action.configuration = carrier.getAnnotation(classOf[RequireScope])
    action.delegate = okDelegate
    action
  }

  private def anyScopeAction(
      carrier: Class[?],
      features: FeatureChecker = noFeatures
  ): AnyScopeCheckAction = {
    val action = new AnyScopeCheckAction(features)
    action.configuration = carrier.getAnnotation(classOf[RequireAnyScope])
    action.delegate = okDelegate
    action
  }

  private def principal(
      scopes: Set[String],
      subject: String = "user-123",
      clientId: String = "mobile-app"
  ): Principal =
    new Principal(
      subject,
      clientId,
      scopes.asJava,
      null,
      Set.empty[String].asJava,
      null,
      new JWTClaimsSet.Builder().subject(subject).build()
    )

  private def request(principal: Option[Principal]): Http.Request = {
    val base = new Http.RequestBuilder().method("GET").uri("/x").build()
    principal.fold(base)(pr => base.addAttr(SecurityAttrs.PRINCIPAL, pr))
  }

  private def run(action: Action[?], httpRequest: Http.Request): Result =
    action.call(httpRequest).toCompletableFuture.join()

  private def challenge(result: Result): String =
    result.headers().asScala.getOrElse(Http.HeaderNames.WWW_AUTHENTICATE, "")

  // ── ScopeCheckAction (ALL) ──────────────────────────────────────────────

  test("no principal → 401 invalid_token") {
    val result = run(scopeAction(classOf[SingleCarrier]), request(None))
    assertEquals(result.status(), 401)
    assert(challenge(result).contains("invalid_token"))
  }

  test("missing scope → 403 advertising the required scope") {
    val result = run(
      scopeAction(classOf[SingleCarrier]),
      request(Some(principal(Set("accounts.read"))))
    )
    assertEquals(result.status(), 403)
    assert(challenge(result).contains("insufficient_scope"))
    assert(challenge(result).contains("billing.invoices.read"))
  }

  test("ALL semantics: one of two scopes → 403 advertising the full set") {
    val result = run(
      scopeAction(classOf[AllCarrier]),
      request(Some(principal(Set("billing.invoices.read"))))
    )
    assertEquals(result.status(), 403)
    assert(challenge(result).contains("billing.invoices.read audit.events.read"))
  }

  test("ALL semantics: both scopes present → passes through") {
    val result = run(
      scopeAction(classOf[AllCarrier]),
      request(
        Some(principal(Set("billing.invoices.read", "audit.events.read")))
      )
    )
    assertEquals(result.status(), 200)
  }

  test(
    "client-credentials token (sub == client_id) → 403 insufficient_user_authentication"
  ) {
    val result = run(
      scopeAction(classOf[SingleCarrier]),
      request(
        Some(
          principal(
            Set("billing.invoices.read"),
            subject = "svc-1",
            clientId = "svc-1"
          )
        )
      )
    )
    assertEquals(result.status(), 403)
    assert(challenge(result).contains("insufficient_user_authentication"))
  }

  test("requireUserIdentity = false admits machine tokens") {
    val result = run(
      scopeAction(classOf[MachineCarrier]),
      request(
        Some(
          principal(
            Set("reports.exports.read"),
            subject = "svc-1",
            clientId = "svc-1"
          )
        )
      )
    )
    assertEquals(result.status(), 200)
  }

  test("feature gate consults the FeatureChecker and fails closed") {
    val denied = run(
      scopeAction(classOf[GatedCarrier]),
      request(Some(principal(Set("billing.invoices.read"))))
    )
    assertEquals(denied.status(), 403)

    val granted = run(
      scopeAction(
        classOf[GatedCarrier],
        (feature, _) => feature == "invoicing"
      ),
      request(Some(principal(Set("billing.invoices.read"))))
    )
    assertEquals(granted.status(), 200)
  }

  // ── AnyScopeCheckAction (ANY) ───────────────────────────────────────────

  test("any-of passes when one accepted scope is present") {
    val result = run(
      anyScopeAction(classOf[AnyCarrier]),
      request(Some(principal(Set("billing.invoices.manage"))))
    )
    assertEquals(result.status(), 200)
  }

  test("any-of rejects when none are present, advertising every option") {
    val result = run(
      anyScopeAction(classOf[AnyCarrier]),
      request(Some(principal(Set("accounts.read"))))
    )
    assertEquals(result.status(), 403)
    assert(
      challenge(result).contains("billing.invoices.read billing.invoices.manage")
    )
  }

  test("any-of with no principal → 401") {
    val result = run(anyScopeAction(classOf[AnyCarrier]), request(None))
    assertEquals(result.status(), 401)
  }

  test("any-of enforces the shared user-identity policy") {
    val result = run(
      anyScopeAction(classOf[AnyCarrier]),
      request(
        Some(
          principal(
            Set("billing.invoices.manage"),
            subject = "svc-1",
            clientId = "svc-1"
          )
        )
      )
    )
    assertEquals(result.status(), 403)
    assert(challenge(result).contains("insufficient_user_authentication"))
  }

  test("empty any-of list fails closed") {
    val result = run(
      anyScopeAction(classOf[EmptyAnyCarrier]),
      request(Some(principal(Set("billing.invoices.read"))))
    )
    assertEquals(result.status(), 403)
  }

}
