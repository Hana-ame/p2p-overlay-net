package native

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"strconv"
	"time"
)

// discoverExternalUDP sends an RFC 5389 Binding Request from the listening UDP socket
// to Lighthouse's STUN reflector and records the XOR-MAPPED-ADDRESS as our external
// advertised endpoint. The main UDP read loop routes STUN responses to stunRespCh.
func (l *Listener) discoverExternalUDP(stunAddr string) {
	if l.udpConn == nil || stunAddr == "" {
		return
	}
	raddr, err := net.ResolveUDPAddr("udp", stunAddr)
	if err != nil {
		return
	}
	var req [20]byte
	binary.BigEndian.PutUint16(req[0:2], 0x0001) // STUN Binding Request
	binary.BigEndian.PutUint16(req[2:4], 0)
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	if _, err := rand.Read(req[8:20]); err != nil {
		return
	}
	if _, err := l.udpConn.WriteToUDP(req[:], raddr); err != nil {
		return
	}

	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case resp := <-l.stunRespCh:
			if len(resp) < 20 || string(resp[8:20]) != string(req[8:20]) {
				continue
			}
			if addr, ok := parseSTUNXorMapped(resp); ok {
				l.stunMapVal.Store(addr)
				return
			}
		case <-deadline.C:
			return
		case <-l.ctx.Done():
			return
		}
	}
}

// parseSTUNXorMapped extracts the XOR-MAPPED-ADDRESS (0x0020) attribute of a STUN
// Binding Success Response and returns it as "ip:port".
func parseSTUNXorMapped(resp []byte) (string, bool) {
	const magicCookie uint32 = 0x2112A442
	if len(resp) < 20 || binary.BigEndian.Uint32(resp[4:8]) != magicCookie {
		return "", false
	}
	attrLen := int(binary.BigEndian.Uint16(resp[2:4]))
	end := 20 + attrLen
	if end > len(resp) {
		end = len(resp)
	}
	off := 20
	for off+4 <= end {
		typ := binary.BigEndian.Uint16(resp[off : off+2])
		ln := int(binary.BigEndian.Uint16(resp[off+2 : off+4]))
		valStart := off + 4
		valEnd := valStart + ln
		if valEnd > len(resp) {
			return "", false
		}
		if typ == 0x0020 && ln >= 8 && resp[valStart+1] == 0x01 {
			xport := binary.BigEndian.Uint16(resp[valStart+2 : valStart+4])
			port := int(xport) ^ int(magicCookie>>16)
			xip := binary.BigEndian.Uint32(resp[valStart+4 : valStart+8])
			ip := make(net.IP, 4)
			binary.BigEndian.PutUint32(ip, xip^magicCookie)
			return net.JoinHostPort(ip.String(), strconv.Itoa(port)), true
		}
		off = valEnd + ((4 - ln%4) % 4)
	}
	return "", false
}