import Foundation
import Testing

@testable import SSHKit

/// A dial that finds no route to the host is tried once more after a short wait (Code C-011, Database D-023).
struct SocketRetryTests {
  @Test func unreachableIsOnlyNoRouteOrNoNetwork() {
    #if !os(Windows)
      #expect(SocketError.failed(code: EHOSTUNREACH, "No route to host").isUnreachable)
      #expect(SocketError.failed(code: ENETUNREACH, "Network is unreachable").isUnreachable)
      #expect(!SocketError.failed(code: ECONNREFUSED, "Connection refused").isUnreachable)
    #endif
    #expect(!SocketError.timedOut.isUnreachable)
    #expect(!SocketError.hostNotFound("x").isUnreachable)
  }

  /// A documentation address (RFC 3849) has no route on most machines: the dial fails twice, the second time after
  /// the wait. Where it's routed and times out instead, there's nothing to check.
  @Test func anUnreachableAddressIsDialedTwice() {
    let started = Date()
    do {
      let socket = try Sockets.connect(host: "2001:db8::1", port: 22, timeout: 4)
      Sockets.close(socket)
    } catch {
      if error.isUnreachable { #expect(Date().timeIntervalSince(started) >= Sockets.unreachableRetryDelay) }
    }
  }

  /// What a local port forward does: listens, is dialed, and passes bytes both ways. Accepting asks for no address,
  /// which Android's wrapper once took for a crash.
  @Test func aListenerAcceptsAndTalks() throws {
    let listener = try Sockets.listen(host: "127.0.0.1", port: 0)
    defer { Sockets.close(listener.socket) }
    let client = try Sockets.connect(host: "127.0.0.1", port: listener.port, timeout: 5)
    defer { Sockets.close(client) }
    let server = try #require(Sockets.accept(listener.socket))
    defer { Sockets.close(server) }
    for (from, to) in [(client, server), (server, client)] {
      let sent = [UInt8]("hello".utf8)
      #expect(sent.withUnsafeBytes { Sockets.send(from, $0) } == .bytes(5))
      _ = Sockets.wait(to, for: Sockets.readable, milliseconds: 5000)
      var received = [UInt8](repeating: 0, count: 16)
      #expect(received.withUnsafeMutableBytes { Sockets.receive(to, into: $0) } == .bytes(5))
      #expect(Array(received.prefix(5)) == sent)
    }
  }
}
