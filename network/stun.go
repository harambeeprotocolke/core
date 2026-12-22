// Package network — STUN client for public IP discovery (RFC 5389).
//
// When a node starts behind NAT (home router, corporate firewall), it needs
// to discover its public IP:port so other nodes on the internet can reach it.
// The STUN protocol sends aBinding Request to a public STUN server, which
// responds with the client's public IP:port as seen by the server.
//
// Usage:
//
//	pubIP, err := DiscoverPublicIP("stun.l.google.com:19302")
//	if err != nil {
//	    log.Printf("STUN failed, using manual --advertise-addr: %v", err)
//	}
//
// For automatic port forwarding, combine with UPnP (upnp.go).
package network

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// STUN message types (RFC 5389 §6).
const (
	stunBindingRequest  = 0x0001
	stunBindingResponse = 0x0101
)

// STUN attributes (RFC 5389 §15).
const (
	attrMappedAddress = 0x0001
	attrXORMappedAddr = 0x0020
)

// stunCookie is the magic cookie (RFC 5389 §6): XOR'd into transaction ID
// to distinguish STUN from TURN messages.
var stunCookie = []byte{0x21, 0x12, 0xa4, 0x42}

// DefaultSTUNServer is Google's public STUN server (free, reliable).
const DefaultSTUNServer = "stun.l.google.com:19302"

// DiscoverPublicIP queries a STUN server to discover this node's public
// IP:port. The localAddr is the local address the node is bound to
// (e.g. "0.0.0.0:8080"); if empty, a default UDP socket is created.
//
// Returns the public IP:port as seen by the STUN server, or an error
// if the STUN server is unreachable or the response is malformed.
func DiscoverPublicIP(stunServer string, localAddr string) (net.IP, int, error) {
	if stunServer == "" {
		stunServer = DefaultSTUNServer
	}

	// Resolve the STUN server address.
	udpAddr, err := net.ResolveUDPAddr("udp4", stunServer)
	if err != nil {
		return nil, 0, fmt.Errorf("stun: resolve %s: %w", stunServer, err)
	}

	// Bind a local UDP socket.
	var localUDP *net.UDPAddr
	if localAddr != "" {
		localUDP, err = net.ResolveUDPAddr("udp4", localAddr)
		if err != nil {
			return nil, 0, fmt.Errorf("stun: resolve local %s: %w", localAddr, err)
		}
	}
	conn, err := net.ListenUDP("udp4", localUDP)
	if err != nil {
		return nil, 0, fmt.Errorf("stun: listen: %w", err)
	}
	defer conn.Close()

	// Build a Binding Request (RFC 5389 §6).
	txID := make([]byte, 12)
	_, _ = rand.Read(txID)
	copy(txID[4:], stunCookie) // cookie in bytes 4-7

	// Message: type(2) + length(2) + cookie(4) + txID(12) = 20 bytes
	msg := make([]byte, 20)
	binary.BigEndian.PutUint16(msg[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(msg[2:4], 0) // no attributes
	copy(msg[4:8], stunCookie)
	copy(msg[8:20], txID)

	// Send the request.
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = conn.WriteToUDP(msg, udpAddr)
	if err != nil {
		return nil, 0, fmt.Errorf("stun: send: %w", err)
	}

	// Read the response.
	buf := make([]byte, 1024)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, 0, fmt.Errorf("stun: recv: %w", err)
	}

	// Parse the response.
	return parseSTUNResponse(buf[:n])
}

// parseSTUNResponse extracts the mapped IP:port from a STUN Binding Response.
func parseSTUNResponse(data []byte) (net.IP, int, error) {
	if len(data) < 20 {
		return nil, 0, fmt.Errorf("stun: response too short (%d bytes)", len(data))
	}

	// Verify message type.
	msgType := binary.BigEndian.Uint16(data[0:2])
	if msgType != stunBindingResponse {
		return nil, 0, fmt.Errorf("stun: unexpected message type 0x%04x", msgType)
	}

	// Verify magic cookie.
	if data[4] != stunCookie[0] || data[5] != stunCookie[1] ||
		data[6] != stunCookie[2] || data[7] != stunCookie[3] {
		return nil, 0, fmt.Errorf("stun: missing magic cookie")
	}

	// Parse attributes.
	off := 20
	msgLen := int(binary.BigEndian.Uint16(data[2:4]))
	for off+4 <= 20+msgLen && off+4 <= len(data) {
		attrType := binary.BigEndian.Uint16(data[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		off += 4

		if off+attrLen > len(data) {
			break
		}

		switch attrType {
		case attrXORMappedAddr:
			if attrLen >= 8 {
				family := data[off+1]
				if family == 0x01 { // IPv4
					port := int(binary.BigEndian.Uint16(data[off+2:off+4])) ^ 0x2112
					ip := make(net.IP, 4)
					for i := 0; i < 4; i++ {
						ip[i] = data[off+4+i] ^ stunCookie[i]
					}
					return ip, port, nil
				}
			}
		case attrMappedAddress:
			if attrLen >= 8 {
				family := data[off+1]
				if family == 0x01 { // IPv4
					port := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
					ip := make(net.IP, 4)
					copy(ip, data[off+4:off+8])
					return ip, port, nil
				}
			}
		}

		// Skip padding to 4-byte boundary.
		padded := (attrLen + 3) & ^3
		off += padded
	}

	return nil, 0, fmt.Errorf("stun: no mapped address in response")
}
