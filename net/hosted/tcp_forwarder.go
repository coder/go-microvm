// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"net"
)

// TCPForwarder handles an outbound IPv4 TCP connection from the guest.
//
// The connection is a standard [net.Conn]. Its RemoteAddr is the original
// guest source address, and its LocalAddr is the original destination address
// requested by the guest. The forwarder owns the connection for the duration
// of ForwardTCP. The hosted network closes it after ForwardTCP returns.
//
// Configuring a TCPForwarder disables the hosted network's default behavior of
// dialing the destination on the host. Gateway listeners, hosted HTTP services,
// and host-to-guest port forwards continue to use their dedicated paths.
type TCPForwarder interface {
	ForwardTCP(ctx context.Context, conn net.Conn) error
}

// TCPForwarderFunc adapts a function to [TCPForwarder].
type TCPForwarderFunc func(ctx context.Context, conn net.Conn) error

// ForwardTCP calls f(ctx, conn).
func (f TCPForwarderFunc) ForwardTCP(ctx context.Context, conn net.Conn) error {
	return f(ctx, conn)
}

// WithTCPForwarder installs a caller-owned catch-all IPv4 TCP forwarder.
//
// The forwarder receives outbound guest connections that are not handled by a
// listener inside the hosted network. In particular, gateway listeners and
// hosted HTTP services take precedence. When configured, no fallback host dial
// is attempted before or after the forwarder runs.
func WithTCPForwarder(forwarder TCPForwarder) Option {
	return func(p *Provider) {
		p.tcpForwarder = forwarder
		p.tcpForwarderConfigured = true
	}
}
