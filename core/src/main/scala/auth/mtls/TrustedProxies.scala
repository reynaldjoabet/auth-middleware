package auth
package mtls

import java.net.{Inet4Address, InetAddress, UnknownHostException}

/**
  * The proxies a forwarded client-certificate header is accepted from: CIDR blocks (RFC 4632).
  *
  * An IPv4 peer seen on a dual-stack socket as an IPv4-mapped IPv6 address (`::ffff:10.0.0.1`)
  * counts as IPv4; Java's [[java.net.InetAddress]] already gives it as one. A block only matches
  * addresses of its own family.
  */
final class TrustedProxies private (blocks: List[TrustedProxies.Block]) {

  def size: Int         = blocks.size
  def isEmpty: Boolean  = blocks.isEmpty
  def nonEmpty: Boolean = blocks.nonEmpty

  def contains(peer: InetAddress): Boolean = blocks.exists(_.contains(peer.getAddress))

  override def toString: String = blocks.mkString("TrustedProxies(", ", ", ")")

}

object TrustedProxies {

  val none: TrustedProxies = new TrustedProxies(Nil)

  private final class Block(network: InetAddress, prefix: Int) {

    private val bytes = network.getAddress

    def contains(address: Array[Byte]): Boolean =
      address.length == bytes.length && (0 until prefix).forall { bitIndex =>
        val mask = 0x80 >> (bitIndex % 8)
        (address(bitIndex / 8) & mask) == (bytes(bitIndex / 8) & mask)
      }

    override def toString: String = s"${network.getHostAddress}/$prefix"

  }

  /**
    * Blocks from a comma- or whitespace-separated list (`10.0.0.0/8, fd00::/8`). A bare address is
    * a single host. `Left` names the first entry that doesn't parse.
    */
  def parse(value: String): Either[String, TrustedProxies] = {
    val entries = value.split("[,\\s]+").toList.filter(_.nonEmpty)
    val parsed  = entries.map(entry => entry -> parseBlock(entry))
    parsed.collectFirst { case (entry, None) => entry } match {
      case Some(bad) => Left(s"'$bad' is not a CIDR block or IP address")
      case None      => Right(new TrustedProxies(parsed.flatMap(_._2)))
    }
  }

  private def parseBlock(entry: String): Option[Block] =
    entry.split("/", -1) match {
      case Array(address)         => parseAddress(address).map(ip => new Block(ip, addressBits(ip)))
      case Array(address, prefix) =>
        for {
          ip     <- parseAddress(address)
          length <- prefix.toIntOption
          // Written as IPv6 but IPv4 inside: the prefix counts the 96 mapped bits.
          mapped = address.contains(':') && ip.isInstanceOf[Inet4Address]
          own    = if (mapped) length - 96 else length
          if own >= 0 && own <= addressBits(ip)
        } yield new Block(ip, own)
      case _ => None
    }

  private def addressBits(ip: InetAddress): Int = ip.getAddress.length * 8

  private val Octet = "(?:0|[1-9][0-9]{0,2})"
  private val V4    = s"$Octet(?:\\.$Octet){3}".r
  private val V6    = "[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*".r

  // Only literals reach `getByName`, which would look a host name up in DNS. A
  // name containing ':' is never looked up; it is refused if it isn't IPv6.
  private def parseAddress(address: String): Option[InetAddress] =
    if (V4.matches(address) && address.split('.').forall(_.toInt <= 255) || V6.matches(address))
      try Some(InetAddress.getByName(address))
      catch { case _: UnknownHostException => None }
    else None

}
