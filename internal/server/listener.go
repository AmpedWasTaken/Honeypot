package server

import (
	"net"
	"sync"
)

type limitedListener struct {
	net.Listener
	slots chan struct{}
	done chan struct{}
	once sync.Once
}
func newLimitedListener(l net.Listener, max int) *limitedListener {
	return &limitedListener{Listener:l, slots:make(chan struct{}, max), done:make(chan struct{})}
}
func (l *limitedListener) Accept() (net.Conn, error) {
	select { case l.slots <- struct{}{}: case <-l.done: return nil, net.ErrClosed }
	conn, err := l.Listener.Accept()
	if err != nil { <-l.slots; return nil, err }
	return &limitedConn{Conn:conn, release:func(){ <-l.slots }}, nil
}
func (l *limitedListener) Close() error {
	l.once.Do(func(){ close(l.done) })
	return l.Listener.Close()
}
type limitedConn struct {
	net.Conn
	once sync.Once
	release func()
}
func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
