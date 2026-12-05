package mobilepq

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

type deadlineDatagram struct {
	data []byte
	size int
	err  error
}

// DeadlineConn owns only the connected Rosenpass datagram transport. Keep a
// complete framed read pending across polling deadlines: timing out a partial
// UoT/SS/WebSocket read would otherwise discard framing or authenticated state.
// Writes remain synchronous and require the original transport's real deadline.
// No upstream or raw-socket capability is exposed.
type DeadlineConn struct {
	raw         net.Conn
	mu          sync.Mutex
	readMu      sync.Mutex
	writeMu     sync.Mutex
	readWhen    time.Time
	readChanged chan struct{}
	pending     bool
	readerDone  chan struct{}
	result      chan deadlineDatagram
	closed      chan struct{}
	closeOnce   sync.Once
	closeErr    error
}

func NewDeadlineConn(raw net.Conn) *DeadlineConn {
	return &DeadlineConn{raw: raw, readChanged: make(chan struct{}),
		result: make(chan deadlineDatagram, 1), closed: make(chan struct{})}
}

func (c *DeadlineConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func (c *DeadlineConn) beginRead() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isClosed() {
		return net.ErrClosed
	}
	if c.pending {
		return nil
	}
	c.pending = true
	done := make(chan struct{})
	c.readerDone = done
	go func() {
		defer close(done)
		data := make([]byte, 65535)
		n, err := c.raw.Read(data)
		if n < 0 || n > len(data) {
			n, err = 0, io.ErrShortBuffer
		}
		select {
		case <-c.closed:
			clear(data)
		case c.result <- deadlineDatagram{data, n, err}:
		}
	}()
	return nil
}

func (c *DeadlineConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if err := c.beginRead(); err != nil {
		return 0, err
	}
	for {
		c.mu.Lock()
		when, changed, done := c.readWhen, c.readChanged, c.readerDone
		c.mu.Unlock()
		if c.isClosed() {
			return 0, net.ErrClosed
		}
		if !when.IsZero() && !time.Now().Before(when) {
			return 0, &net.OpError{Op: "read", Net: "pq", Err: os.ErrDeadlineExceeded}
		}
		var timeout <-chan time.Time
		var timer *time.Timer
		if !when.IsZero() {
			timer = time.NewTimer(time.Until(when))
			timeout = timer.C
		}
		stop := func() {
			if timer != nil {
				timer.Stop()
			}
		}
		select {
		case <-c.closed:
			stop()
			return 0, net.ErrClosed
		case <-changed:
			stop()
		case <-timeout:
			stop()
			return 0, &net.OpError{Op: "read", Net: "pq", Err: os.ErrDeadlineExceeded}
		case packet := <-c.result:
			stop()
			<-done
			c.mu.Lock()
			c.pending = false
			c.mu.Unlock()
			defer clear(packet.data)
			if c.isClosed() {
				return 0, net.ErrClosed
			}
			return copy(p, packet.data[:packet.size]), packet.err
		}
	}
}

func (c *DeadlineConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.isClosed() {
		return 0, net.ErrClosed
	}
	if len(p) > 65535 {
		return 0, io.ErrShortBuffer
	}
	n, err := c.raw.Write(p)
	if n < 0 || n > len(p) {
		return 0, errors.Join(err, io.ErrShortWrite)
	}
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

func (c *DeadlineConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		close(c.closed)
		done := c.readerDone
		c.mu.Unlock()
		// Do not extend a blocked writer for a graceful WebSocket close. Its
		// retained write bound must interrupt the original encrypted stream.
		_ = c.raw.SetWriteDeadline(time.Now())
		closeErr := c.raw.Close()
		if done != nil {
			<-done
		}
		c.readMu.Lock()
		select {
		case packet := <-c.result:
			clear(packet.data)
		default:
		}
		c.readMu.Unlock()
		c.writeMu.Lock()
		c.writeMu.Unlock()
		c.closeErr = closeErr
	})
	return c.closeErr
}

func (c *DeadlineConn) SetReadDeadline(when time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isClosed() {
		return net.ErrClosed
	}
	close(c.readChanged)
	c.readWhen, c.readChanged = when, make(chan struct{})
	return nil
}

func (c *DeadlineConn) SetWriteDeadline(when time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isClosed() {
		return net.ErrClosed
	}
	return c.raw.SetWriteDeadline(when)
}

func (c *DeadlineConn) SetDeadline(when time.Time) error {
	return errors.Join(c.SetWriteDeadline(when), c.SetReadDeadline(when))
}

func (c *DeadlineConn) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *DeadlineConn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

var _ net.Conn = (*DeadlineConn)(nil)
