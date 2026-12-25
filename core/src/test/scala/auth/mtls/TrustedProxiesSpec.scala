package auth
package mtls

import java.net.InetAddress

import munit.FunSuite

class TrustedProxiesSpec extends FunSuite {

  private def proxies(value: String): TrustedProxies =
    TrustedProxies.parse(value).fold(fail(_), identity)

  private def trusts(value: String, peer: String): Boolean =
    proxies(value).contains(InetAddress.getByName(peer))

  test("CIDR blocks and bare addresses, separated by commas or spaces") {
    assert(proxies("").isEmpty)
    assertEquals(proxies("10.0.0.0/8,192.168.1.10  fd00::/8").size, 3)
  }

  List(
    ("10.0.0.0/8", "10.255.255.255", true),
    ("10.0.0.0/8", "11.0.0.0", false),
    ("10.0.0.128/25", "10.0.0.129", true),
    ("10.0.0.128/25", "10.0.0.127", false),
    ("192.168.1.10", "192.168.1.10", true),
    ("192.168.1.10", "192.168.1.11", false),
    ("0.0.0.0/0", "203.0.113.7", true),
    ("0.0.0.0/0", "2001:db8::1", false),
    ("fd00::/8", "fd12::1", true),
    ("fd00::/8", "fe80::1", false),
    ("::/0", "10.0.0.1", false),
    // The same IPv4 address however the socket or the setting writes it.
    ("10.0.0.0/8", "::ffff:10.0.0.1", true),
    ("::ffff:10.0.0.0/104", "10.1.2.3", true),
    ("::ffff:10.0.0.0/104", "11.1.2.3", false)
  ).foreach { case (value, peer, expected) =>
    test(s"$value ${if (expected) "trusts" else "does not trust"} $peer") {
      assertEquals(trusts(value, peer), expected)
    }
  }

  List(
    "nope",
    "proxy.example",
    "10.0.0.0/33",
    "10.0.0.0/-1",
    "10.0.0.0/",
    "10.0.0.0/8/8",
    "10.1",
    "256.0.0.1",
    "010.0.0.1",
    "fd00::/129",
    "fd00:::1",
    "::ffff:10.0.0.0/8"
  ).foreach { entry =>
    test(s"'$entry' is refused by name") {
      assertEquals(
        TrustedProxies.parse(s"10.0.0.0/8, $entry").left.toOption,
        Some(s"'$entry' is not a CIDR block or IP address")
      )
    }
  }

}
