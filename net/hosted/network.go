// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"

	"github.com/containers/gvisor-tap-vsock/pkg/services/dhcp"
	gvdns "github.com/containers/gvisor-tap-vsock/pkg/services/dns"
	"github.com/containers/gvisor-tap-vsock/pkg/services/forwarder"
	"github.com/containers/gvisor-tap-vsock/pkg/tap"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/stacklok/go-microvm/net/topology"
)

const networkNICID tcpip.NICID = 1

// Network is the caller-facing hosted network API.
//
// It deliberately exposes only the TCP operations needed by hosted callers.
// The underlying gVisor stack remains private to the provider.
type Network struct {
	stack         *stack.Stack
	networkSwitch *tap.Switch
}

// Listen creates a TCP listener inside the hosted network.
func (n *Network) Listen(network, address string) (net.Listener, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("only tcp is supported")
	}
	fullAddress, err := fullAddress(address)
	if err != nil {
		return nil, err
	}
	return gonet.ListenTCP(n.stack, fullAddress, ipv4.ProtocolNumber)
}

// DialContextTCP opens a TCP connection inside the hosted network.
func (n *Network) DialContextTCP(ctx context.Context, address string) (net.Conn, error) {
	fullAddress, err := fullAddress(address)
	if err != nil {
		return nil, err
	}
	return gonet.DialContextTCP(ctx, n.stack, fullAddress, ipv4.ProtocolNumber)
}

// AcceptQemu bridges a QEMU-framed Ethernet stream to the hosted network.
func (n *Network) AcceptQemu(ctx context.Context, conn net.Conn) error {
	return n.networkSwitch.Accept(ctx, conn, types.QemuProtocol)
}

// BytesSent returns bytes sent to connected virtual devices.
func (n *Network) BytesSent() uint64 {
	return n.networkSwitch.Sent
}

// BytesReceived returns bytes received from connected virtual devices.
func (n *Network) BytesReceived() uint64 {
	return n.networkSwitch.Received
}

func (n *Network) close() {
	n.stack.Destroy()
}

func newNetwork(ctx context.Context, tcpForwarder TCPForwarder, tcpDNSHandler dns.Handler) (*Network, error) {
	_, err := net.ParseMAC(topology.GatewayMAC)
	if err != nil {
		return nil, fmt.Errorf("parse gateway MAC: %w", err)
	}
	_, subnet, err := net.ParseCIDR(topology.Subnet)
	if err != nil {
		return nil, fmt.Errorf("parse subnet: %w", err)
	}

	ipPool := tap.NewIPPool(subnet)
	ipPool.Reserve(net.ParseIP(topology.GatewayIP), topology.GatewayMAC)

	tapEndpoint, err := tap.NewLinkEndpoint(false, topology.MTU, topology.GatewayMAC, topology.GatewayIP, nil)
	if err != nil {
		return nil, fmt.Errorf("create tap endpoint: %w", err)
	}
	networkSwitch := tap.NewSwitch(false)
	tapEndpoint.Connect(networkSwitch)
	networkSwitch.Connect(tapEndpoint)

	var endpoint stack.LinkEndpoint = tapEndpoint

	networkStack := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			arp.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
		},
	})
	if err := networkStack.CreateNIC(networkNICID, endpoint); err != nil {
		return nil, errors.New(err.String())
	}
	if err := networkStack.AddProtocolAddress(networkNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4Slice(net.ParseIP(topology.GatewayIP).To4()).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		return nil, errors.New(err.String())
	}
	networkStack.SetSpoofing(networkNICID, true)
	networkStack.SetPromiscuousMode(networkNICID, true)

	tcpipSubnet, err := tcpip.NewSubnet(tcpip.AddrFromSlice(subnet.IP), tcpip.MaskFromBytes(subnet.Mask))
	if err != nil {
		return nil, fmt.Errorf("create route subnet: %w", err)
	}
	networkStack.SetRouteTable([]tcpip.Route{{Destination: tcpipSubnet, NIC: networkNICID}})

	network := &Network{stack: networkStack, networkSwitch: networkSwitch}
	if err := network.addServices(ctx, tcpForwarder, tcpDNSHandler, ipPool); err != nil {
		network.close()
		return nil, err
	}
	return network, nil
}

func (n *Network) addServices(ctx context.Context, tcpForwarder TCPForwarder, tcpDNSHandler dns.Handler, ipPool *tap.IPPool) error {
	if tcpForwarder == nil {
		var natLock sync.Mutex
		forward := forwarder.TCP(n.stack, nil, &natLock, false)
		n.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, forward.HandlePacket)
	} else {
		forward := tcp.NewForwarder(n.stack, 0, 1024, func(request *tcp.ForwarderRequest) {
			var wq waiter.Queue
			endpoint, err := request.CreateEndpoint(&wq)
			request.Complete(err != nil)
			if err != nil {
				slog.Debug("create forwarded TCP endpoint", "error", err.String())
				return
			}

			conn := gonet.NewTCPConn(&wq, endpoint)
			defer conn.Close()
			if err := tcpForwarder.ForwardTCP(ctx, conn); err != nil {
				slog.Debug("hosted TCP forwarder ended", "error", err)
			}
		})
		n.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, forward.HandlePacket)
	}

	var natLock sync.Mutex
	udpForward := forwarder.UDP(n.stack, nil, &natLock, false)
	n.stack.SetTransportProtocolHandler(udp.ProtocolNumber, udpForward.HandlePacket)

	dnsUDP, err := gonet.DialUDP(n.stack, &tcpip.FullAddress{
		NIC:  networkNICID,
		Addr: tcpip.AddrFrom4Slice(net.ParseIP(topology.GatewayIP).To4()),
		Port: 53,
	}, nil, ipv4.ProtocolNumber)
	if err != nil {
		return fmt.Errorf("listen for DNS over UDP: %w", err)
	}
	dnsTCP, err := gonet.ListenTCP(n.stack, tcpip.FullAddress{
		NIC:  networkNICID,
		Addr: tcpip.AddrFrom4Slice(net.ParseIP(topology.GatewayIP).To4()),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		_ = dnsUDP.Close()
		return fmt.Errorf("listen for DNS over TCP: %w", err)
	}
	dnsServer, err := gvdns.New(dnsUDP, dnsTCP, nil)
	if err != nil {
		_ = dnsUDP.Close()
		_ = dnsTCP.Close()
		return fmt.Errorf("create DNS server: %w", err)
	}
	go logServiceError("DNS UDP", dnsServer.Serve)
	if tcpDNSHandler == nil {
		go logServiceError("DNS TCP", dnsServer.ServeTCP)
	} else {
		go logServiceError("DNS TCP", func() error { return serveTCPDNS(dnsTCP, tcpDNSHandler) })
	}

	dhcpServer, err := dhcp.New(&types.Configuration{
		Subnet:            topology.Subnet,
		GatewayIP:         topology.GatewayIP,
		GatewayMacAddress: topology.GatewayMAC,
		MTU:               topology.MTU,
	}, n.stack, ipPool)
	if err != nil {
		return fmt.Errorf("create DHCP server: %w", err)
	}
	go logServiceError("DHCP", dhcpServer.Serve)
	return nil
}

func serveTCPDNS(listener net.Listener, handler dns.Handler) error {
	return (&dns.Server{Listener: listener, Handler: handler}).ActivateAndServe()
}

func logServiceError(name string, serve func() error) {
	if err := serve(); err != nil && !errors.Is(err, io.EOF) {
		slog.Debug("hosted network service ended", "service", name, "error", err)
	}
}

func fullAddress(address string) (tcpip.FullAddress, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return tcpip.FullAddress{}, err
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return tcpip.FullAddress{}, fmt.Errorf("invalid IPv4 address %q", host)
	}
	portNumber, err := net.LookupPort("tcp", port)
	if err != nil {
		return tcpip.FullAddress{}, err
	}
	return tcpip.FullAddress{
		NIC:  networkNICID,
		Addr: tcpip.AddrFrom4Slice(ip),
		Port: uint16(portNumber),
	}, nil
}
