package app.infra

import scala.concurrent.duration.FiniteDuration

import app.infra.postgres.PostgresStores
import app.infra.redis.{RedisDpopJtiStore, RedisDpopNonceStore}
import auth.{ServiceConfig, StoreBackend, TokenDenylist}
import auth.dpop.{DpopJtiStore, DpopNonceStore}
import sage.backend.SageClient
import zio.{Scope, ZIO}

/**
  * The auth state every node must share, from whichever backend `app.store.backend` names.
  *
  * @param nonces
  *   single-use DPoP nonces, given their lifetime; used only in nonce mode `redis`, whatever the
  *   backend
  */
final case class SharedStores(
    denylist: TokenDenylist,
    jtis: DpopJtiStore,
    nonces: FiniteDuration => DpopNonceStore
)

object SharedStores {

  def scoped(config: ServiceConfig): ZIO[Scope, Throwable, SharedStores] =
    config.store.backend match {
      case StoreBackend.Redis =>
        val timeout = config.redis.commandTimeout
        SageClient.scoped(config.redis.toSageConfig).map(redis(_, timeout))
      case StoreBackend.Postgres => PostgresStores.scoped(config.db, config.store.postgres)
    }

  def redis(client: SageClient, timeout: FiniteDuration): SharedStores =
    SharedStores(
      TokenDenylist.redis(client, timeout),
      new RedisDpopJtiStore(client, timeout),
      lifetime => new RedisDpopNonceStore(client, timeout, lifetime)
    )

}
