// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	propnet "github.com/stacklok/go-microvm/net"
)

func TestNetworkAcceptQemuUsesLengthPrefixedEthernetFrames(t *testing.T) {
	t.Parallel()

	p := NewProvider()
	require.NoError(t, p.Start(context.Background(), propnet.Config{LogDir: t.TempDir()}))
	defer p.Stop()

	guestConn, networkConn := net.Pipe()
	defer guestConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	acceptDone := make(chan error, 1)
	go func() {
		acceptDone <- p.Network().AcceptQemu(ctx, networkConn)
	}()

	guestMAC := []byte{0x02, 0x4b, 0x72, 0x75, 0x6e, 0x00}
	request := buildARPRequest(guestMAC, net.ParseIP("192.168.127.2").To4(), net.ParseIP("192.168.127.1").To4())
	_, err := guestConn.Write(prefixed(request))
	require.NoError(t, err)

	require.NoError(t, guestConn.SetReadDeadline(time.Now().Add(5*time.Second)))
	response := readPrefixed(t, guestConn)
	require.Len(t, response, 42)

	assert.Equal(t, guestMAC, response[0:6])
	assert.Equal(t, uint16(0x0806), binary.BigEndian.Uint16(response[12:14]))
	assert.Equal(t, uint16(2), binary.BigEndian.Uint16(response[20:22]))
	assert.Equal(t, []byte(net.ParseIP("192.168.127.1").To4()), response[28:32])
	assert.Equal(t, []byte(net.ParseIP("192.168.127.2").To4()), response[38:42])

	cancel()
	_ = guestConn.Close()
	select {
	case <-acceptDone:
	case <-time.After(5 * time.Second):
		t.Fatal("AcceptQemu did not stop after cancellation")
	}
}

func buildARPRequest(sourceMAC, sourceIP, targetIP []byte) []byte {
	frame := make([]byte, 42)
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(frame[6:12], sourceMAC)
	binary.BigEndian.PutUint16(frame[12:14], 0x0806)

	binary.BigEndian.PutUint16(frame[14:16], 1)
	binary.BigEndian.PutUint16(frame[16:18], 0x0800)
	frame[18] = 6
	frame[19] = 4
	binary.BigEndian.PutUint16(frame[20:22], 1)
	copy(frame[22:28], sourceMAC)
	copy(frame[28:32], sourceIP)
	copy(frame[38:42], targetIP)
	return frame
}
