package tlsingress

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// proxyHeaderTimeout bounds how long a relay has to send its header. A relay
// writes it as soon as it connects, before any client byte.
const proxyHeaderTimeout = 5 * time.Second

// relayListener reads the PROXY protocol header from each connection that
// comes from a listed relay before handing the connection on. Each header is
// read on its own goroutine, so a relay that stalls holds up only its own
// connection, not Accept.
type relayListener struct {
	net.Listener

	relays []netip.Prefix
	onErr  func(remote net.Addr, err error)

	ready chan net.Conn
	done  chan struct{}
	err   error
	once  sync.Once
}

// relayConn is a connection whose client a relay named.
type relayConn struct {
	net.Conn

	client netip.AddrPort
}

func newRelayListener(inner net.Listener, relays []netip.Prefix, onErr func(net.Addr, error)) *relayListener {
	l := &relayListener{Listener: inner, relays: relays, onErr: onErr, ready: make(chan net.Conn), done: make(chan struct{})}
	go l.acceptLoop()
	return l
}

func (l *relayListener) acceptLoop() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			_ = l.closeWith(err)
			return
		}
		go l.admit(c)
	}
}

// admit passes c on as it is unless it comes from a relay, whose header it
// reads first. A relay connection without a valid header is closed.
func (l *relayListener) admit(c net.Conn) {
	remote, ok := addrPort(c.RemoteAddr())
	if !ok || !l.fromRelay(remote.Addr()) {
		l.deliver(c)
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
	client, named, err := readProxyHeader(c)
	if err != nil {
		l.onErr(c.RemoteAddr(), err)
		c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	if !named {
		client = remote
	}
	l.deliver(&relayConn{Conn: c, client: client})
}

func (l *relayListener) deliver(c net.Conn) {
	select {
	case l.ready <- c:
	case <-l.done:
		c.Close()
	}
}

func (l *relayListener) fromRelay(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, relay := range l.relays {
		if relay.Contains(addr) {
			return true
		}
	}
	return false
}

func (l *relayListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		if l.err != nil {
			return nil, l.err
		}
		return nil, net.ErrClosed
	}
}

func (l *relayListener) Close() error {
	return l.closeWith(nil)
}

// closeWith closes the listener once, recording why Accept stopped. The
// cause is set before done closes, so Accept reads it after.
func (l *relayListener) closeWith(cause error) error {
	var err error
	l.once.Do(func() {
		l.err = cause
		close(l.done)
		err = l.Listener.Close()
	})
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func addrPort(addr net.Addr) (netip.AddrPort, bool) {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		ap := tcp.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	}
	if addr == nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}
