package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

// This listener is owned by the agent. Retain the request's local destination:
// an unconstrained wildcard reply can select a different local interface IP.
type privateDatagramConn struct {
	conn *net.UDPConn
	oob  [128]byte
}

func newPrivateDatagramConn(pc net.PacketConn) (*privateDatagramConn, error) {
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		return nil, errors.New("private datagram endpoint requires a UDP listener")
	}
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, errors.New("private datagram endpoint has no UDP local address")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var optionErr error
	err = raw.Control(func(fd uintptr) {
		if local.IP.To4() != nil {
			optionErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
			return
		}
		optionErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO, 1)
		if optionErr != nil {
			return
		}
		var onlyIPv6 int
		onlyIPv6, optionErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY)
		if optionErr == nil && onlyIPv6 == 0 {
			optionErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
		}
	})
	if err != nil {
		return nil, err
	}
	if optionErr != nil {
		return nil, optionErr
	}
	return &privateDatagramConn{conn: conn}, nil
}

func (c *privateDatagramConn) readFrom(buffer []byte) (int, net.Addr, []byte, error) {
	for {
		n, controlN, flags, peer, err := c.conn.ReadMsgUDP(buffer, c.oob[:])
		if err != nil {
			return n, peer, nil, err
		}
		if n < 0 || n > len(buffer) || controlN < 0 || controlN > len(c.oob) {
			continue
		}
		source, ok := privateDatagramReplyControl(c.oob[:controlN], peer, flags)
		if !ok {
			continue
		}
		return n, peer, source, nil
	}
}

func (c *privateDatagramConn) writeTo(packet []byte, address net.Addr, source []byte) (int, error) {
	peer, ok := address.(*net.UDPAddr)
	if !ok || len(source) == 0 {
		return 0, errors.New("private datagram reply lacks its received endpoint")
	}
	n, _, err := c.conn.WriteMsgUDP(packet, source, peer)
	return n, err
}

// Only kernel ancillary data supplies this address. Do not echo arbitrary
// control messages, force the incoming interface for routed unicast, or infer
// the reply source from a peer-controlled payload.
func privateDatagramReplyControl(control []byte, peer *net.UDPAddr, flags int) ([]byte, bool) {
	if len(control) > 128 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || peer == nil {
		return nil, false
	}
	peerIP, ok := netip.AddrFromSlice(peer.IP)
	if !ok {
		return nil, false
	}
	ipv4 := peerIP.Unmap().Is4()
	messages, err := syscall.ParseSocketControlMessage(control)
	if err != nil || len(messages) == 0 {
		return nil, false
	}
	var destination netip.Addr
	var ifIndex uint32
	var seen4, seen6 bool
	consumed := 0
	for _, message := range messages {
		consumed += syscall.CmsgSpace(len(message.Data))
		var address netip.Addr
		var index uint32
		switch {
		case message.Header.Level == syscall.IPPROTO_IP && message.Header.Type == syscall.IP_PKTINFO:
			if !ipv4 || seen4 || len(message.Data) != syscall.SizeofInet4Pktinfo {
				return nil, false
			}
			seen4 = true
			address = netip.AddrFrom4([4]byte(message.Data[8:12]))
			index = binary.NativeEndian.Uint32(message.Data[:4])
		case message.Header.Level == syscall.IPPROTO_IPV6 && message.Header.Type == syscall.IPV6_PKTINFO:
			if seen6 || len(message.Data) != syscall.SizeofInet6Pktinfo {
				return nil, false
			}
			seen6 = true
			address = netip.AddrFrom16([16]byte(message.Data[:16]))
			if address.Is4In6() != ipv4 {
				return nil, false
			}
			address = address.Unmap()
			index = binary.NativeEndian.Uint32(message.Data[16:20])
		default:
			continue
		}
		if !address.IsGlobalUnicast() && !address.IsLoopback() && !address.IsLinkLocalUnicast() {
			return nil, false
		}
		if destination.IsValid() && (destination != address || ifIndex != index) {
			return nil, false
		}
		destination, ifIndex = address, index
	}
	if !destination.IsValid() || consumed < len(control) {
		return nil, false
	}
	if ipv4 {
		reply := make([]byte, syscall.CmsgSpace(syscall.SizeofInet4Pktinfo))
		header := (*syscall.Cmsghdr)(unsafe.Pointer(&reply[0]))
		header.Level, header.Type = syscall.IPPROTO_IP, syscall.IP_PKTINFO
		header.SetLen(syscall.CmsgLen(syscall.SizeofInet4Pktinfo))
		// ipi_spec_dst selects the original local address without constraining
		// the reply to the request's incoming (possibly tunnel) interface.
		address := destination.As4()
		copy(reply[syscall.CmsgLen(0)+4:], address[:])
		return reply, true
	}
	if destination.IsLinkLocalUnicast() && ifIndex == 0 {
		return nil, false
	}
	reply := make([]byte, syscall.CmsgSpace(syscall.SizeofInet6Pktinfo))
	header := (*syscall.Cmsghdr)(unsafe.Pointer(&reply[0]))
	header.Level, header.Type = syscall.IPPROTO_IPV6, syscall.IPV6_PKTINFO
	header.SetLen(syscall.CmsgLen(syscall.SizeofInet6Pktinfo))
	address := destination.As16()
	data := reply[syscall.CmsgLen(0):]
	copy(data, address[:])
	if destination.IsLinkLocalUnicast() {
		binary.NativeEndian.PutUint32(data[16:20], ifIndex)
	}
	return reply, true
}
