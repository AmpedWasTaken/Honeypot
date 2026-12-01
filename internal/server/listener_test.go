package server

import (
	"net"
	"testing"
	"time"
)

func TestLimitedListenerReleasesSlotOnClose(t *testing.T) {
	base, err := net.Listen("tcp","127.0.0.1:0"); if err != nil { t.Fatal(err) }
	l := newLimitedListener(base,1)
	defer l.Close()
	first, err := net.Dial("tcp",l.Addr().String()); if err != nil { t.Fatal(err) }
	defer first.Close()
	c, err := l.Accept(); if err != nil { t.Fatal(err) }
	second, err := net.Dial("tcp",l.Addr().String()); if err != nil { t.Fatal(err) }
	defer second.Close()
	ch := make(chan net.Conn,1)
	go func(){ next, _ := l.Accept(); ch <- next }()
	select { case next := <-ch: if next != nil { next.Close() }; t.Fatal("connection limit bypassed"); case <-time.After(30*time.Millisecond): }
	c.Close()
	select { case next := <-ch: if next == nil { t.Fatal("accept failed") }; next.Close(); case <-time.After(2*time.Second): t.Fatal("slot not released") }
}
