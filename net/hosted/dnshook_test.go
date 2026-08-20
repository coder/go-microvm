// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/go-microvm/internal/testutil"
	propnet "github.com/stacklok/go-microvm/net"
	"github.com/stacklok/go-microvm/net/firewall"
)

// recordingDNSHook answers every query with a fixed payload and remembers what
// it was asked about.
type recordingDNSHook struct {
	answer    []byte
	egress    chan *firewall.PacketHeader
	ingressed chan *firewall.PacketHeader
}

func newRecordingDNSHook(answer []byte) *recordingDNSHook {
	return &recordingDNSHook{
		answer:    answer,
		egress:    make(chan *firewall.PacketHeader, 4),
		ingressed: make(chan *firewall.PacketHeader, 4),
	}
}

func (h *recordingDNSHook) HandleEgress(frame []byte, hdr *firewall.PacketHeader) firewall.InterceptResult {
	h.egress <- hdr
	resp, err := buildDNSResponseFrame(frame, h.answer)
	if err != nil {
		return firewall.InterceptResult{Action: firewall.InterceptDrop}
	}
	return firewall.InterceptResult{Action: firewall.InterceptRespond, ResponseFrame: resp}
}

func (h *recordingDNSHook) HandleIngress(_ []byte, hdr *firewall.PacketHeader) {
	h.ingressed <- hdr
}

func TestProviderRejectsTCPDNSHandlerWithoutDNSHook(t *testing.T) {
	t.Parallel()

	p := NewProvider(WithTCPDNSHandler(dns.HandlerFunc(func(dns.ResponseWriter, *dns.Msg) {})))
	err := p.Start(context.Background(), propnet.Config{LogDir: testutil.ShortTempDir(t)})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires a DNS hook")
	assert.Nil(t, p.Network())
}

func TestProviderTCPDNSHandlerAnswersGuest(t *testing.T) {
	t.Parallel()

	queried := make(chan string, 1)
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		queried <- req.Question[0].Name
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("203.0.113.7").To4(),
		})
		require.NoError(t, w.WriteMsg(resp))
	})
	p := NewProvider(WithDNSHook(newRecordingDNSHook(nil)), WithTCPDNSHandler(handler))
	require.NoError(t, p.Start(context.Background(), propnet.Config{LogDir: testutil.ShortTempDir(t)}))
	defer p.Stop()

	guest := attachGuestStack(t, p.Network())
	defer guest.Destroy()
	conn, err := dialGuestTCP(t.Context(), guest, "192.168.127.1:53")
	require.NoError(t, err)
	defer conn.Close()

	dnsConn := &dns.Conn{Conn: conn}
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	require.NoError(t, dnsConn.WriteMsg(req))
	resp, err := dnsConn.ReadMsg()
	require.NoError(t, err)
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, "203.0.113.7", resp.Answer[0].(*dns.A).A.String())

	select {
	case got := <-queried:
		assert.Equal(t, "example.com.", got)
	case <-time.After(5 * time.Second):
		t.Fatal("custom TCP DNS handler did not receive the query")
	}
}

func TestProvider_StartWithDNSHook(t *testing.T) {
	t.Parallel()

	dir := testutil.ShortTempDir(t)
	p := NewProvider(WithDNSHook(newRecordingDNSHook([]byte("answer"))))

	// No firewall rules: the hook alone must be enough to install a relay,
	// because without one nothing consults it.
	err := p.Start(context.Background(), propnet.Config{LogDir: dir})
	require.NoError(t, err)
	defer p.Stop()

	assert.NotNil(t, p.Relay(), "Relay should be non-nil with a DNS hook")
}

func TestProvider_StartWithDNSHook_ConflictsWithEgressPolicy(t *testing.T) {
	t.Parallel()

	dir := testutil.ShortTempDir(t)
	p := NewProvider(WithDNSHook(newRecordingDNSHook(nil)))

	err := p.Start(context.Background(), propnet.Config{
		LogDir: dir,
		EgressPolicy: &propnet.EgressPolicy{
			AllowedHosts: []propnet.EgressHost{{Name: "example.com"}},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "set only one")

	// The failure must leave nothing running.
	assert.Nil(t, p.VirtualNetwork())
	assert.Nil(t, p.Relay())
}

// TestProvider_DNSHookAnswersQuery drives the relay the provider built with a
// DNS query, so the test covers the wiring rather than just the field.
func TestProvider_DNSHookAnswersQuery(t *testing.T) {
	t.Parallel()

	hook := newRecordingDNSHook([]byte("an answer"))
	dir := testutil.ShortTempDir(t)
	p := NewProvider(WithDNSHook(hook))

	require.NoError(t, p.Start(context.Background(), propnet.Config{
		LogDir: dir,
		// Deny by default, to show the hook answers before filtering: a
		// query allowed by no rule still gets a reply.
		FirewallDefaultAction: firewall.Deny,
	}))
	defer p.Stop()

	relay := p.Relay()
	require.NotNil(t, relay)

	vmSide, relayVM := net.Pipe()
	_, relayNet := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = relay.Run(ctx, relayVM, relayNet) }()

	query := buildTestDNSQueryFrame([]byte("a query"))
	_, err := vmSide.Write(prefixed(query))
	require.NoError(t, err)

	select {
	case hdr := <-hook.egress:
		assert.Equal(t, uint16(53), hdr.DstPort)
	case <-time.After(5 * time.Second):
		t.Fatal("the hook was never asked about the query")
	}

	require.NoError(t, vmSide.SetReadDeadline(time.Now().Add(5*time.Second)))
	got := readPrefixed(t, vmSide)
	assert.Equal(t, []byte("an answer"), got[len(got)-len("an answer"):],
		"the hook's answer should reach the VM")
}

// prefixed frames a payload the way the gvproxy/libkrun protocol does.
func prefixed(frame []byte) []byte {
	out := make([]byte, 4+len(frame))
	binary.BigEndian.PutUint32(out[:4], uint32(len(frame)))
	copy(out[4:], frame)
	return out
}

// readPrefixed reads one length-prefixed frame.
func readPrefixed(t *testing.T, conn net.Conn) []byte {
	t.Helper()

	var lenBuf [4]byte
	_, err := io.ReadFull(conn, lenBuf[:])
	require.NoError(t, err)

	frame := make([]byte, binary.BigEndian.Uint32(lenBuf[:]))
	_, err = io.ReadFull(conn, frame)
	require.NoError(t, err)
	return frame
}

const (
	testEthHeaderLen = 14
	testUDPHeaderLen = 8
)

// buildTestDNSQueryFrame builds an Ethernet + IPv4 + UDP frame addressed to the
// gateway's DNS port, carrying payload.
func buildTestDNSQueryFrame(payload []byte) []byte {
	const ipHdrLen = 20
	udpLen := testUDPHeaderLen + len(payload)
	frame := make([]byte, testEthHeaderLen+ipHdrLen+udpLen)

	copy(frame[0:6], []byte{0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd})  // gateway MAC
	copy(frame[6:12], []byte{0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xee}) // guest MAC
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)

	ip := testEthHeaderLen
	frame[ip] = 0x45
	binary.BigEndian.PutUint16(frame[ip+2:ip+4], uint16(ipHdrLen+udpLen))
	frame[ip+8] = 64
	frame[ip+9] = 17
	copy(frame[ip+12:ip+16], net.ParseIP("192.168.127.2").To4())
	copy(frame[ip+16:ip+20], net.ParseIP("192.168.127.1").To4())
	binary.BigEndian.PutUint16(frame[ip+10:ip+12], testIPChecksum(frame[ip:ip+ipHdrLen]))

	udp := ip + ipHdrLen
	binary.BigEndian.PutUint16(frame[udp:udp+2], 40000)
	binary.BigEndian.PutUint16(frame[udp+2:udp+4], 53)
	binary.BigEndian.PutUint16(frame[udp+4:udp+6], uint16(udpLen))
	copy(frame[udp+testUDPHeaderLen:], payload)

	return frame
}

// buildDNSResponseFrame swaps the query's addresses and replaces its payload,
// which is what a hook that answers a query has to do.
func buildDNSResponseFrame(query []byte, payload []byte) ([]byte, error) {
	const ipHdrLen = 20
	headerLen := testEthHeaderLen + ipHdrLen + testUDPHeaderLen
	if len(query) < headerLen {
		return nil, io.ErrUnexpectedEOF
	}

	resp := make([]byte, headerLen+len(payload))
	copy(resp, query[:headerLen])
	copy(resp[0:6], query[6:12])
	copy(resp[6:12], query[0:6])

	ip := testEthHeaderLen
	copy(resp[ip+12:ip+16], query[ip+16:ip+20])
	copy(resp[ip+16:ip+20], query[ip+12:ip+16])

	udp := ip + ipHdrLen
	copy(resp[udp:udp+2], query[udp+2:udp+4])
	copy(resp[udp+2:udp+4], query[udp:udp+2])
	copy(resp[headerLen:], payload)

	binary.BigEndian.PutUint16(resp[ip+2:ip+4], uint16(ipHdrLen+testUDPHeaderLen+len(payload)))
	resp[ip+10], resp[ip+11] = 0, 0
	binary.BigEndian.PutUint16(resp[ip+10:ip+12], testIPChecksum(resp[ip:ip+ipHdrLen]))
	binary.BigEndian.PutUint16(resp[udp+4:udp+6], uint16(testUDPHeaderLen+len(payload)))

	return resp, nil
}

// testIPChecksum computes the IPv4 header checksum per RFC 791.
func testIPChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
