package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func fixtureSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// 仅在回环上启动一次 SSH 握手；使用内存文件系统，不访问 Runner 文件。
func TestSFTPHostKeyAndTransfer(t *testing.T) {
	key := fixtureSigner(t)
	for _, matched := range []bool{true, false} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer listener.Close()
			done := make(chan struct{})
			cfg := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
				if m.User() == "fixture" && string(password) == "fixture" {
					return nil, nil
				}
				return nil, invalid
			}}
			cfg.AddHostKey(key)
			go func() {
				defer close(done)
				c, e := listener.Accept()
				if e != nil {
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				srv, chans, reqs, e := ssh.NewServerConn(c, cfg)
				if e != nil {
					return
				}
				defer srv.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					if ch.ChannelType() != "session" {
						_ = ch.Reject(ssh.UnknownChannelType, "")
						continue
					}
					session, requests, e := ch.Accept()
					if e != nil {
						return
					}
					defer session.Close()
					for req := range requests {
						var sub struct{ Name string }
						yes := req.Type == "subsystem" && ssh.Unmarshal(req.Payload, &sub) == nil && sub.Name == "sftp"
						_ = req.Reply(yes, nil)
						if yes {
							service := sftp.NewRequestServer(session, sftp.InMemHandler())
							defer service.Close()
							_ = service.Serve()
							return
						}
					}
				}
			}()
			expected := key.PublicKey()
			if !matched {
				expected = fixtureSigner(t).PublicKey()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			fs, err := connect(ctx, plan{Protocol: "sftp", IP: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Username: "fixture", Password: "fixture", HostKey: string(ssh.MarshalAuthorizedKey(expected))})
			if !matched {
				if err == nil {
					fs.close()
					t.Fatal("接受了变更的主机公钥")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer fs.close()
					if err = fs.mkdir("dir"); err != nil {
						t.Fatal(err)
					}
					payload := bytes.Repeat([]byte{0, 255, 1}, 16000)
					if err = fs.put("dir/temp", bytes.NewReader(payload)); err != nil {
						t.Fatal(err)
					}
					if err = fs.rename("dir/temp", "dir/result"); err != nil {
						t.Fatal(err)
					}
					r, err := fs.open("dir/result")
					if err != nil {
						t.Fatal(err)
					}
					defer r.Close()
					data, err := io.ReadAll(r)
					if err != nil || !bytes.Equal(data, payload) {
						t.Fatal("SFTP 文件内容不一致")
					}
				}()
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("SSH 服务未关闭")
			}
		}()
	}
}
