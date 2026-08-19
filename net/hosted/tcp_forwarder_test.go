// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	propnet "github.com/stacklok/go-microvm/net"
)

func TestProviderRejectsNilTCPForwarder(t *testing.T) {
	t.Parallel()

	p := NewProvider(WithTCPForwarder(nil))
	err := p.Start(context.Background(), propnet.Config{LogDir: t.TempDir()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must not be nil")
	assert.Nil(t, p.Network())
}

func TestProviderPortForwardEndToEnd(t *testing.T) {
	t.Parallel()

	hostPort := freePort(t)
	p := NewProvider()
	require.NoError(t, p.Start(context.Background(), propnet.Config{
		LogDir: t.TempDir(),
		Forwards: []propnet.PortForward{{
			Host:  hostPort,
			Guest: 8080,
		}},
	}))
	defer p.Stop()

	guest := attachGuestStack(t, p.Network())
	defer guest.Destroy()
	listener, err := gonet.ListenTCP(guest, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4Slice(net.ParseIP("192.168.127.2").To4()),
		Port: 8080,
	}, ipv4.ProtocolNumber)
	require.NoError(t, err)
	defer listener.Close()

	accepted := make(chan net.Conn, 2)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	hostConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(hostPort))), 5*time.Second)
	require.NoError(t, err)
	defer hostConn.Close()

	var guestConn net.Conn
	select {
	case guestConn = <-accepted:
	case err := <-acceptErr:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("guest listener did not receive the forwarded connection")
	}
	defer guestConn.Close()

	require.NoError(t, hostConn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = hostConn.Write([]byte("ping"))
	require.NoError(t, err)
	got := make([]byte, len("ping"))
	_, err = io.ReadFull(guestConn, got)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(got))
}

func TestProviderTCPForwarderReceivesOriginalAddresses(t *testing.T) {
	t.Parallel()

	gotConn := make(chan net.Conn, 1)
	p := NewProvider(WithTCPForwarder(TCPForwarderFunc(func(_ context.Context, conn net.Conn) error {
		gotConn <- conn
		_, err := io.Copy(conn, conn)
		return err
	})))

	require.NoError(t, p.Start(context.Background(), propnet.Config{LogDir: t.TempDir()}))
	defer p.Stop()

	guest := attachGuestStack(t, p.VirtualNetwork())
	defer guest.Destroy()

	const destination = "203.0.113.7:8443"
	conn, err := dialGuestTCP(context.Background(), guest, destination)
	require.NoError(t, err)
	defer conn.Close()

	select {
	case intercepted := <-gotConn:
		assert.Equal(t, destination, intercepted.LocalAddr().String())
		remote := intercepted.RemoteAddr().(*net.TCPAddr)
		assert.Equal(t, "192.168.127.2", remote.IP.String())
		assert.NotZero(t, remote.Port)
	case <-time.After(5 * time.Second):
		t.Fatal("TCP forwarder did not receive the connection")
	}

	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	got := make([]byte, len("ping"))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(got))
}

func TestProviderTCPForwarderPreservesNetworkListeners(t *testing.T) {
	t.Parallel()

	forwarded := make(chan net.Conn, 1)
	p := NewProvider(WithTCPForwarder(TCPForwarderFunc(func(_ context.Context, conn net.Conn) error {
		forwarded <- conn
		return nil
	})))
	require.NoError(t, p.Start(context.Background(), propnet.Config{LogDir: t.TempDir()}))
	defer p.Stop()

	listener, err := p.Network().Listen("tcp", "192.168.127.1:8443")
	require.NoError(t, err)
	defer listener.Close()

	guest := attachGuestStack(t, p.Network())
	defer guest.Destroy()

	guestConn, err := dialGuestTCP(context.Background(), guest, "192.168.127.1:8443")
	require.NoError(t, err)
	defer guestConn.Close()

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	var serviceConn net.Conn
	select {
	case serviceConn = <-accepted:
	case err := <-acceptErr:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("hosted listener did not receive the connection")
	}
	defer serviceConn.Close()

	select {
	case conn := <-forwarded:
		_ = conn.Close()
		t.Fatal("catch-all TCP forwarder received a hosted listener connection")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestProviderTCPForwarderDisablesExternalDial(t *testing.T) {
	t.Parallel()

	hostIP := hostIPv4(t)
	hostListener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: hostIP})
	require.NoError(t, err)
	defer hostListener.Close()

	forwarded := make(chan struct{}, 1)
	p := NewProvider(WithTCPForwarder(TCPForwarderFunc(func(_ context.Context, _ net.Conn) error {
		forwarded <- struct{}{}
		return nil
	})))
	require.NoError(t, p.Start(context.Background(), propnet.Config{LogDir: t.TempDir()}))
	defer p.Stop()

	guest := attachGuestStack(t, p.VirtualNetwork())
	defer guest.Destroy()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialGuestTCP(ctx, guest, hostListener.Addr().String())
	if err == nil {
		_ = conn.Close()
	}

	select {
	case <-forwarded:
	case <-ctx.Done():
		t.Fatal("TCP forwarder did not receive the connection")
	}

	require.NoError(t, hostListener.SetDeadline(time.Now().Add(200*time.Millisecond)))
	accepted, err := hostListener.Accept()
	if accepted != nil {
		_ = accepted.Close()
	}
	require.Error(t, err)
	assert.True(t, errors.Is(err, os.ErrDeadlineExceeded))
}

func TestProviderWithoutTCPForwarderKeepsExternalDial(t *testing.T) {
	t.Parallel()

	hostIP := hostIPv4(t)
	hostListener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: hostIP})
	require.NoError(t, err)
	defer hostListener.Close()

	p := NewProvider()
	require.NoError(t, p.Start(context.Background(), propnet.Config{LogDir: t.TempDir()}))
	defer p.Stop()

	guest := attachGuestStack(t, p.VirtualNetwork())
	defer guest.Destroy()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	guestConn, err := dialGuestTCP(ctx, guest, hostListener.Addr().String())
	require.NoError(t, err)
	defer guestConn.Close()

	require.NoError(t, hostListener.SetDeadline(time.Now().Add(5*time.Second)))
	hostConn, err := hostListener.Accept()
	require.NoError(t, err)
	defer hostConn.Close()

	require.NoError(t, guestConn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = guestConn.Write([]byte("ping"))
	require.NoError(t, err)
	got := make([]byte, len("ping"))
	_, err = io.ReadFull(hostConn, got)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(got))
}

func hostIPv4(t *testing.T) net.IP {
	t.Helper()

	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		require.NoError(t, err)
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err == nil && ip.To4() != nil {
				return ip.To4()
			}
		}
	}
	t.Fatal("no non-loopback IPv4 address is available")
	return nil
}

func dialGuestTCP(ctx context.Context, guest *stack.Stack, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	portNumber, err := net.LookupPort("tcp", port)
	if err != nil {
		return nil, err
	}
	return gonet.DialContextTCP(ctx, guest, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4Slice(net.ParseIP(host).To4()),
		Port: uint16(portNumber),
	}, ipv4.ProtocolNumber)
}

func attachGuestStack(t *testing.T, network *Network) *stack.Stack {
	t.Helper()
	require.NotNil(t, network)

	guestMAC, err := net.ParseMAC("02:4b:72:75:6e:00")
	require.NoError(t, err)
	channelEndpoint := channel.New(256, 1514, tcpip.LinkAddress(guestMAC))
	guest := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			arp.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	require.NoError(t, asError(guest.CreateNIC(1, ethernet.New(channelEndpoint))))
	require.NoError(t, asError(guest.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4Slice(net.ParseIP("192.168.127.2").To4()),
			PrefixLen: 24,
		},
	}, stack.AddressProperties{})))

	gateway := tcpip.AddrFrom4Slice(net.ParseIP("192.168.127.1").To4())
	guest.SetRouteTable([]tcpip.Route{{
		Destination: header.IPv4EmptySubnet,
		Gateway:     gateway,
		NIC:         1,
	}})

	ctx, cancel := context.WithCancel(context.Background())
	guestConn, networkConn := net.Pipe()
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		_ = network.AcceptQemu(ctx, networkConn)
	}()
	go func() {
		defer wg.Done()
		for {
			packet := channelEndpoint.ReadContext(ctx)
			if packet == nil {
				return
			}
			frame := append([]byte(nil), packet.ToView().AsSlice()...)
			packet.DecRef()
			if err := writeQEMUFrame(guestConn, frame); err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		reader := bufio.NewReader(guestConn)
		for {
			frame, err := readQEMUFrame(reader)
			if err != nil {
				return
			}
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(frame),
			})
			channelEndpoint.InjectInbound(0, packet)
			packet.DecRef()
		}
	}()

	t.Cleanup(func() {
		cancel()
		channelEndpoint.Close()
		_ = guestConn.Close()
		_ = networkConn.Close()
		wg.Wait()
	})
	return guest
}

func writeQEMUFrame(conn net.Conn, frame []byte) error {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(frame)))
	if _, err := conn.Write(length[:]); err != nil {
		return err
	}
	_, err := conn.Write(frame)
	return err
}

func readQEMUFrame(reader io.Reader) ([]byte, error) {
	var length [4]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return nil, err
	}
	frame := make([]byte, binary.BigEndian.Uint32(length[:]))
	if _, err := io.ReadFull(reader, frame); err != nil {
		return nil, err
	}
	return frame, nil
}

func asError(err tcpip.Error) error {
	if err == nil {
		return nil
	}
	return errors.New(err.String())
}
