package http.actions;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;

import auth.FeatureChecker;
import auth.Principal;
import auth.annotation.RequireScope;
import jakarta.inject.Inject;
import play.mvc.Action;
import play.mvc.Http;
import play.mvc.Result;

/**
 * Enforces {@link RequireScope}: ALL listed scopes, an end-user identity
 * unless waived, and the optional feature gate. Reads the principal set by
 * the token pipeline upstream — must be composed after
 * {@code @RequireOAuth2} / {@code @Authenticated}.
 */
public class ScopeCheckAction extends Action<RequireScope> {

    private final FeatureChecker features;

    @Inject
    public ScopeCheckAction(FeatureChecker features) {
        this.features = features;
    }

    @Override
    public CompletionStage<Result> call(Http.Request request) {

        Optional<Principal> principal = ScopePolicy.principal(request);
        if (principal.isEmpty()) {
            return CompletableFuture.completedFuture(
                    ScopePolicy.noPrincipal("@RequireScope"));
        }
        Principal authenticatedPrincipal = principal.get();

        List<String> required = Arrays.asList(configuration.value());
        if (!authenticatedPrincipal.scopes.containsAll(required)) {
            // RFC 6750 §3.1: advertise the full required set; don't enumerate
            // what's missing.
            return CompletableFuture.completedFuture(
                    ScopePolicy.insufficientScope(String.join(" ", required)));
        }

        Optional<Result> rejection = ScopePolicy.checkIdentityAndFeature(
                authenticatedPrincipal, configuration.requireUserIdentity(), configuration.requiredFeature(),
                features);
        return rejection
                .<CompletionStage<Result>>map(CompletableFuture::completedFuture)
                .orElseGet(() -> delegate.call(request));
    }
}
