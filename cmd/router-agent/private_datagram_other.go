//go:build !linux

package main

import "net"

// Keep the existing endpoint behavior on non-server platforms.
type privateDatagramConn struct{ conn net.PacketConn }

func newPrivateDatagramConn(pc net.PacketConn) (*privateDatagramConn, error) {
	return &privateDatagramConn{conn: pc}, nil
}
func (c *privateDatagramConn) readFrom(buffer []byte) (int, net.Addr, []byte, error) {
	n, peer, err := c.conn.ReadFrom(buffer)
	return n, peer, nil, err
}
func (c *privateDatagramConn) writeTo(packet []byte, peer net.Addr, _ []byte) (int, error) {
	return c.conn.WriteTo(packet, peer)
}
