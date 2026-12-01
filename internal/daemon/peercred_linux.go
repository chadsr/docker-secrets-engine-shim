//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// ErrUntrustedPeer: the listener runs as another user. Abstract sockets carry no owner, so anyone can bind one.
var ErrUntrustedPeer = errors.New("daemon socket is served by another user")

// allowedPeerUID accepts the daemon owner's uid and root (dockerd's NRI plugin).
func allowedPeerUID(peer, owner uint32) bool {
	return peer == owner || peer == 0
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
		owner:    uint32(os.Getuid()),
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
			l.logf("closing connection with unknown peer credentials")
			conn.Close()
			continue
		}
		if !allowedPeerUID(cred.Uid, l.owner) {
			l.logf("closing untrusted connection from uid %d (pid %d)", cred.Uid, cred.Pid)
			conn.Close()
			continue
		}
		return conn, nil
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
			conn.Close()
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
