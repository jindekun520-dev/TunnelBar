package internal

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAuthRequestRoundTrip(t *testing.T) {
	b, err := EncodeAuthRequest("alice", "s3cr3t!", "office")
	if err != nil {
		t.Fatal(err)
	}
	u, p, s, err := DecodeAuthRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	if u != "alice" || p != "s3cr3t!" || s != "office" {
		t.Fatalf("got %q %q %q", u, p, s)
	}
	// 损坏也应明确失败
	if _, _, _, err := DecodeAuthRequest(b[:3]); err == nil {
		t.Fatal("truncated frame should fail")
	}
}

func TestPasswordHash(t *testing.T) {
	h1, err := HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	h2, err := HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h2 {
		t.Fatal("salt must differ")
	}
	if !VerifyPassword("correct horse", h1) {
		t.Fatal("verify should pass")
	}
	if VerifyPassword("wrong", h1) {
		t.Fatal("wrong password should fail")
	}
	if !VerifyHashFormat(h1) {
		t.Fatal("format check should pass")
	}
}

func TestAuthDBSiteScope(t *testing.T) {
	h, _ := HashPassword("password123")
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := WriteAuthFile(path, []AuthUser{
		{User: "alice", Hash: h, Sites: []string{"office"}},
		{User: "bob", Hash: h}, // 全站点
	}); err != nil {
		t.Fatal(err)
	}
	db, err := NewAuthDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if c := db.Check("alice", "password123", "office", "ip1"); c != 0 {
		t.Fatalf("alice@office should pass, got %d", c)
	}
	if c := db.Check("alice", "password123", "", "ip2"); c != AuthErrSiteDenied {
		t.Fatalf("alice@default should be denied, got %d", c)
	}
	if c := db.Check("bob", "password123", "whatever", "ip3"); c != 0 {
		t.Fatalf("bob should access all, got %d", c)
	}
	if c := db.Check("alice", "wrong", "office", "ip4"); c != AuthErrBadCred {
		t.Fatalf("wrong pass should fail, got %d", c)
	}

	// 热重载：改文件后无需重建 DB
	if err := WriteAuthFile(path, []AuthUser{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, time.Now().Add(time.Second), time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if c := db.Check("alice", "password123", "office", "ip5"); c != AuthErrBadCred {
		t.Fatalf("removed user should fail after reload, got %d", c)
	}
}

func TestAuthOverSecureConn(t *testing.T) {
	h, _ := HashPassword("password123")
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	if err := WriteAuthFile(path, []AuthUser{{User: "alice", Hash: h, Sites: []string{"office"}}}); err != nil {
		t.Fatal(err)
	}
	db, err := NewAuthDB(path)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	psk := []byte("test-psk")
	serverErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		sec, err := ServerSecure(c, psk)
		if err != nil {
			serverErr <- err
			return
		}
		site, err := ServerAuth(sec, func(u, p, s string) byte {
			return db.Check(u, p, s, "test")
		}, 3*time.Second)
		if err != nil || site != "office" {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	sec, err := DialSecure(ln.Addr().String(), psk, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := ClientAuth(sec, "alice", "password123", "office", 3*time.Second); err != nil {
		t.Fatalf("auth should pass: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
	sec.Close()
}
