//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"

	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// ErrUntrustedPeer means the listener runs as another user. Abstract sockets carry no owner, so anyone can bind one.
var ErrUntrustedPeer = errors.New("daemon socket is served by another user")

// allowedPeerUID accepts the daemon owner's uid and root (dockerd's NRI plugin).
func allowedPeerUID(peer, owner uint32) bool {
	return peer == owner || peer == 0
}

// OwnUID returns this process's uid, as the peer credentials report it. An out-of-range uid matches no peer.
func OwnUID() uint32 {
	uid := os.Getuid()
	if uid < 0 || uint64(uid) > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(uid)
}

type peerCredListener struct {
	net.Listener
	owner uint32
	logf  func(format string, args ...any)
}

// NewPeerCredListener rejects connections from other uids.
// Abstract sockets carry no permissions, so this is their only access control.
func NewPeerCredListener(l net.Listener) net.Listener {
	return &peerCredListener{
		Listener: l,
		owner:    OwnUID(),
		logf:     logrus.WithField("component", "daemon").Warnf,
	}
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}

		cred := peerCred(conn)
		if cred == nil {
			l.reject(conn, "closing connection with unknown peer credentials")
			continue
		}
		if !allowedPeerUID(cred.Uid, l.owner) {
			l.reject(conn, "closing untrusted connection from uid %d (pid %d)", cred.Uid, cred.Pid)
			continue
		}
		return conn, nil
	}
}

// reject closes a connection that failed the peer check.
func (l *peerCredListener) reject(conn net.Conn, format string, args ...any) {
	l.logf(format, args...)
	if err := conn.Close(); err != nil {
		l.logf("closing rejected connection: %v", err)
	}
}

// DialPeer returns a dialer that connects only to listeners running as uid.
func DialPeer(uid uint32) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := new(net.Dialer).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if cred := peerCred(conn); cred == nil || cred.Uid != uid {
			_ = conn.Close() // the verdict stands either way
			return nil, fmt.Errorf("%w: %s", ErrUntrustedPeer, addr)
		}
		return conn, nil
	}
}

func peerCred(conn net.Conn) *unix.Ucred {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil
	}
	var cred *unix.Ucred
	raw, err := uc.SyscallConn()
	if err != nil {
		return nil
	}
	_ = raw.Control(func(fd uintptr) {
		cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	return cred
}
