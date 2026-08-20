// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/miekg/dns"

	"github.com/stacklok/go-microvm/internal/logbridge"
	propnet "github.com/stacklok/go-microvm/net"
	"github.com/stacklok/go-microvm/net/egress"
	"github.com/stacklok/go-microvm/net/firewall"
	"github.com/stacklok/go-microvm/net/topology"
)

const socketName = "hosted-net.sock"

// Provider runs a direct gVisor network stack in the caller's process
// and exposes a Unix socket for go-microvm-runner to connect to.
type Provider struct {
	mu                     sync.Mutex
	vn                     *Network
	listener               net.Listener
	sockPath               string
	relay                  *firewall.Relay
	dnsHook                firewall.DNSHook
	tcpDNSHandler          dns.Handler
	tcpForwarder           TCPForwarder
	tcpForwarderConfigured bool
	bgCtx                  context.Context
	cancel                 context.CancelFunc
	wg                     sync.WaitGroup
	forwardListeners       []net.Listener
	activeConns            map[net.Conn]struct{}
	stopping               bool
	pendingServices        []Service
	runningServices        []runningService
}

// Option configures a Provider before it is started.
type Option func(*Provider)

// WithDNSHook installs a caller-supplied DNS hook in the firewall relay.
//
// The relay consults the hook for every UDP frame to or from port 53, before
// the packet filter runs, and a hook that answers a query has that answer
// written straight back to the guest. That makes it the only place a caller can
// see, record or resolve UDP DNS: the virtual network's own resolver already
// owns the gateway's port 53, so a resolver the caller runs on the host is
// unreachable from the guest, and the gvisor stack exposes no way to listen for
// UDP inside it. Use [WithTCPDNSHandler] for the corresponding TCP fallback.
//
// It conflicts with [propnet.Config.EgressPolicy], which builds a hook of its
// own. Start reports an error when both are set rather than silently dropping
// one of them.
func WithDNSHook(hook firewall.DNSHook) Option {
	return func(p *Provider) { p.dnsHook = hook }
}

// WithTCPDNSHandler replaces the virtual network's default DNS-over-TCP
// resolver. It is intended to pair with [WithDNSHook]: the hook records and
// answers ordinary UDP queries, while the handler serves complete responses
// when a guest retries a truncated answer over TCP.
func WithTCPDNSHandler(handler dns.Handler) Option {
	return func(p *Provider) { p.tcpDNSHandler = handler }
}

// NewProvider creates a new hosted network provider.
func NewProvider(opts ...Option) *Provider {
	p := &Provider{activeConns: make(map[net.Conn]struct{})}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Start launches the virtual network and begins listening on a Unix socket.
// It satisfies the [net.Provider] interface.
func (p *Provider) Start(ctx context.Context, cfg propnet.Config) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.vn != nil {
		return fmt.Errorf("provider already started")
	}

	if p.tcpDNSHandler != nil && p.dnsHook == nil {
		return fmt.Errorf("TCP DNS handler requires a DNS hook so UDP queries are also intercepted")
	}
	if p.dnsHook != nil && cfg.EgressPolicy != nil {
		return fmt.Errorf("egress policy and a caller-supplied DNS hook both intercept DNS: set only one")
	}

	if p.tcpForwarderConfigured && p.tcpForwarder == nil {
		return fmt.Errorf("TCP forwarder must not be nil")
	}

	// Redirect logs from the reused gvisor-tap-vsock DHCP, DNS, and switch
	// components through slog so they follow the caller's logging configuration.
	logbridge.RedirectLogrus()

	bgCtx, cancel := context.WithCancel(ctx)
	p.bgCtx = bgCtx
	p.cancel = cancel

	// Create the virtual network stack.
	vn, err := newNetwork(bgCtx, p.tcpForwarder, p.tcpDNSHandler)
	if err != nil {
		cancel()
		return fmt.Errorf("create virtual network: %w", err)
	}
	p.vn = vn

	// Start any registered services on the virtual network.
	if err := p.startServices(); err != nil {
		cancel()
		vn.close()
		return fmt.Errorf("start services: %w", err)
	}

	// Prepare the Unix socket path.
	p.sockPath = filepath.Join(cfg.LogDir, socketName)

	// Remove stale socket if present.
	if err := os.Remove(p.sockPath); err != nil && !os.IsNotExist(err) {
		p.cleanStartFailure(cancel, vn)
		return fmt.Errorf("remove stale socket: %w", err)
	}

	listener, err := net.Listen("unix", p.sockPath)
	if err != nil {
		p.cleanStartFailure(cancel, vn)
		return fmt.Errorf("listen on unix socket: %w", err)
	}
	p.listener = listener

	// Set up firewall relay (with optional egress policy).
	if err := p.startForwards(cfg.Forwards); err != nil {
		_ = listener.Close()
		p.listener = nil
		p.cleanStartFailure(cancel, vn)
		return fmt.Errorf("start port forwards: %w", err)
	}

	if cfg.EgressPolicy != nil {
		p.relay = p.buildEgressRelay(bgCtx, cfg)
	} else if len(cfg.FirewallRules) > 0 || p.dnsHook != nil {
		filter := firewall.NewFilter(cfg.FirewallRules, cfg.FirewallDefaultAction)
		if p.dnsHook != nil {
			p.relay = firewall.NewRelayWithDNSHook(filter, p.dnsHook)
		} else {
			p.relay = firewall.NewRelay(filter)
		}
		filter.StartExpiry(bgCtx)
	}

	// Accept connections in the background.
	p.wg.Add(1)
	go p.acceptLoop()

	return nil
}

// SocketPath returns the path to the Unix socket for go-microvm-runner.
func (p *Provider) SocketPath() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sockPath
}

// Stop terminates the provider and cleans up resources.
func (p *Provider) Stop() {
	p.mu.Lock()
	p.stopping = true
	services := p.snapshotAndClearServices()
	cancel := p.cancel
	listener := p.listener
	vn := p.vn
	forwardListeners := p.forwardListeners
	p.forwardListeners = nil
	activeConns := make([]net.Conn, 0, len(p.activeConns))
	for conn := range p.activeConns {
		activeConns = append(activeConns, conn)
	}
	sockPath := p.sockPath
	p.mu.Unlock()

	// Shut down HTTP services outside the lock so Shutdown's blocking
	// does not prevent other callers from acquiring the mutex.
	p.shutdownServices(services)

	if cancel != nil {
		cancel()
	}
	for _, ln := range forwardListeners {
		_ = ln.Close()
	}

	if listener != nil {
		_ = listener.Close()
	}
	for _, conn := range activeConns {
		_ = conn.Close()
	}
	if vn != nil {
		vn.close()
	}

	// Wait for the accept loop to finish.
	p.wg.Wait()

	// Clean up the socket file.
	if sockPath != "" {
		_ = os.Remove(sockPath)
	}
}

func (p *Provider) startForwards(forwards []propnet.PortForward) error {
	listeners := make([]net.Listener, 0, len(forwards))
	for _, forward := range forwards {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", forward.Host))
		if err != nil {
			for _, opened := range listeners {
				_ = opened.Close()
			}
			return err
		}
		listeners = append(listeners, ln)
	}
	p.forwardListeners = listeners
	for i, ln := range listeners {
		guestAddr := fmt.Sprintf("%s:%d", topology.GuestIP, forwards[i].Guest)
		p.wg.Add(1)
		go p.forwardLoop(p.bgCtx, ln, guestAddr)
	}
	return nil
}

func (p *Provider) forwardLoop(ctx context.Context, ln net.Listener, guestAddr string) {
	defer p.wg.Done()
	for {
		hostConn, err := ln.Accept()
		if err != nil {
			return
		}
		p.wg.Add(1)
		go p.forwardConn(ctx, hostConn, guestAddr)
	}
}

func (p *Provider) forwardConn(ctx context.Context, hostConn net.Conn, guestAddr string) {
	defer p.wg.Done()
	defer hostConn.Close()

	guestConn, err := p.vn.DialContextTCP(ctx, guestAddr)
	if err != nil {
		return
	}
	defer guestConn.Close()

	done := make(chan struct{}, 2)
	copyConn := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		done <- struct{}{}
	}
	go copyConn(guestConn, hostConn)
	go copyConn(hostConn, guestConn)
	select {
	case <-ctx.Done():
	case <-done:
	}
	_ = hostConn.Close()
	_ = guestConn.Close()
	<-done
}

// Network returns the hosted network's narrow TCP API.
// Returns nil before Start is called.
func (p *Provider) Network() *Network {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.vn
}

// VirtualNetwork returns the hosted network's narrow TCP API.
//
// Deprecated: use [Provider.Network]. This compatibility method retains the
// pre-direct-gVisor accessor name, but returns go-microvm's [Network] type.
func (p *Provider) VirtualNetwork() *Network {
	return p.Network()
}

func (p *Provider) cleanStartFailure(cancel context.CancelFunc, network *Network) {
	cancel()
	p.shutdownServices(p.snapshotAndClearServices())
	network.close()
	p.vn = nil
	p.bgCtx = nil
	p.cancel = nil
}

// Relay returns the firewall relay, or nil if no firewall rules are configured.
func (p *Provider) Relay() *firewall.Relay {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.relay
}

// buildEgressRelay constructs a relay with DNS-based egress filtering.
// It creates implicit rules for DNS, DHCP, and port forwards, then
// wires up a DynamicRules set, Policy, and DNSInterceptor.
func (p *Provider) buildEgressRelay(ctx context.Context, cfg propnet.Config) *firewall.Relay {
	_, gatewayNet, _ := net.ParseCIDR(topology.GatewayIP + "/32")
	_, broadcastNet, _ := net.ParseCIDR("255.255.255.255/32")

	// Build implicit rules that are always needed.
	implicitRules := []firewall.Rule{
		// Allow DNS to gateway.
		{Direction: firewall.Egress, Action: firewall.Allow, Protocol: 17,
			DstCIDR: *gatewayNet, DstPort: 53},
		// Allow DHCP (client -> server): to gateway and broadcast.
		{Direction: firewall.Egress, Action: firewall.Allow, Protocol: 17,
			DstCIDR: *gatewayNet, DstPort: 67},
		{Direction: firewall.Egress, Action: firewall.Allow, Protocol: 17,
			DstCIDR: *broadcastNet, DstPort: 67},
		// Allow DHCP (server -> client): from gateway only.
		{Direction: firewall.Ingress, Action: firewall.Allow, Protocol: 17,
			SrcCIDR: *gatewayNet, SrcPort: 67},
	}

	// Allow ingress on port-forwarded ports.
	for _, pf := range cfg.Forwards {
		implicitRules = append(implicitRules, firewall.Rule{
			Direction: firewall.Ingress,
			Action:    firewall.Allow,
			Protocol:  6,
			DstPort:   pf.Guest,
		})
	}

	// Allow egress to hosted services on the gateway IP.
	// Services bind inside the VirtualNetwork on the gateway address,
	// but packets still traverse the firewall relay — same pattern as DNS/DHCP.
	for _, svc := range p.pendingServices {
		implicitRules = append(implicitRules, firewall.Rule{
			Direction: firewall.Egress,
			Action:    firewall.Allow,
			Protocol:  6, // TCP
			DstCIDR:   *gatewayNet,
			DstPort:   svc.Port,
		})
	}

	// Prepend implicit rules before user-provided rules.
	allRules := make([]firewall.Rule, 0, len(implicitRules)+len(cfg.FirewallRules))
	allRules = append(allRules, implicitRules...)
	allRules = append(allRules, cfg.FirewallRules...)

	// Build egress policy components.
	hosts := make([]egress.HostSpec, len(cfg.EgressPolicy.AllowedHosts))
	for i, h := range cfg.EgressPolicy.AllowedHosts {
		hosts[i] = egress.HostSpec{
			Name:     h.Name,
			Ports:    h.Ports,
			Protocol: h.Protocol,
		}
	}

	gwIP := net.ParseIP(topology.GatewayIP).To4()
	var gatewayIPAddr [4]byte
	copy(gatewayIPAddr[:], gwIP)

	dynamicRules := firewall.NewDynamicRules()
	policy := egress.NewPolicy(hosts)
	interceptor := egress.NewDNSInterceptor(policy, dynamicRules, gatewayIPAddr)

	filter := firewall.NewFilterWithDynamic(allRules, firewall.Deny, dynamicRules)
	filter.StartExpiry(ctx)

	slog.Info("egress policy active",
		"allowed_hosts", len(cfg.EgressPolicy.AllowedHosts),
		"implicit_rules", len(implicitRules),
	)

	return firewall.NewRelayWithDNSHook(filter, interceptor)
}

// acceptLoop accepts connections from go-microvm-runner and bridges them
// to the VirtualNetwork.
func (p *Provider) acceptLoop() {
	defer p.wg.Done()

	for {
		conn, err := p.listener.Accept()
		if err != nil {
			// Listener closed during Stop — expected.
			return
		}

		p.mu.Lock()
		if p.stopping {
			p.mu.Unlock()
			_ = conn.Close()
			return
		}
		p.activeConns[conn] = struct{}{}
		p.wg.Add(1)
		p.mu.Unlock()
		go p.handleConn(conn)
	}
}

// handleConn bridges a single runner connection to the VirtualNetwork.
func (p *Provider) handleConn(runnerConn net.Conn) {
	defer p.wg.Done()
	defer runnerConn.Close()

	p.mu.Lock()
	vn := p.vn
	relay := p.relay
	bgCtx := p.bgCtx
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.activeConns, runnerConn)
		p.mu.Unlock()
	}()

	if relay != nil {
		// With firewall: create an in-memory pipe. The relay sits between
		// the runner connection and one end of the pipe; the other end
		// is passed to AcceptQemu.
		vnConn, relayConn := net.Pipe()

		// Start the relay between runner and the pipe end.
		go func() {
			if err := relay.Run(bgCtx, runnerConn, relayConn); err != nil {
				slog.Debug("relay ended", "error", err)
			}
		}()

		// Bridge pipe's other end to the VirtualNetwork.
		if err := vn.AcceptQemu(bgCtx, vnConn); err != nil {
			slog.Debug("AcceptQemu ended", "error", err)
		}
	} else {
		// Without firewall: direct bridge.
		if err := vn.AcceptQemu(bgCtx, runnerConn); err != nil {
			slog.Debug("AcceptQemu ended", "error", err)
		}
	}
}
