package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hirochachacha/go-smb2"
	"github.com/jlaffaye/ftp"
	"github.com/masterzen/winrm"
	"github.com/pkg/sftp"
	"github.com/willscott/go-nfs-client/nfs"
	"github.com/willscott/go-nfs-client/nfs/rpc"
	"golang.org/x/crypto/ssh"
)

func infos(items []os.FileInfo, err error) ([]entry, error) {
	if err != nil || len(items) > 4098 {
		return nil, errors.Join(err, invalid)
	}
	out := make([]entry, 0, len(items))
	for _, i := range items {
		out = append(out, entry{i.Name(), i.IsDir(), i.Size()})
	}
	return out, nil
}
func copyFile(dst io.WriteCloser, src io.Reader) error {
	_, e := io.Copy(dst, src)
	return errors.Join(e, dst.Close())
}
func connect(ctx context.Context, p plan) (remoteFS, error) {
	var f remoteFS
	addr := net.JoinHostPort(p.IP, strconv.Itoa(p.Port))
	dial := func(network, target string) (net.Conn, error) {
		host, _, e := net.SplitHostPort(target)
		if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).Equal(net.ParseIP(p.IP)) {
			return nil, invalid
		}
		d := net.Dialer{Timeout: 10 * time.Second}
		c, e := d.DialContext(ctx, "tcp", target)
		if e == nil {
			t, _ := ctx.Deadline()
			_ = c.SetDeadline(t)
		}
		return c, e
	}
	switch p.Protocol {
	case "ftp":
		c, e := ftp.Dial(addr, ftp.DialWithDialFunc(dial), ftp.DialWithTrustPasvIP(false))
		if e != nil {
			return f, e
		}
		if e = c.Login(p.Username, p.Password); e != nil {
			_ = c.Quit()
			return f, e
		}
		f.close = func() { _ = c.Quit() }
		f.list = func(s string) ([]entry, error) {
			rows, e := c.List(s)
			if e != nil || len(rows) > 4098 {
				return nil, errors.Join(e, invalid)
			}
			out := make([]entry, 0, len(rows))
			for _, v := range rows {
				out = append(out, entry{v.Name, v.Type == ftp.EntryTypeFolder, int64(v.Size)})
			}
			return out, nil
		}
		f.mkdir = func(s string) error {
			e := c.MakeDir(s)
			if e != nil {
				if c.ChangeDir(s) == nil {
					return nil
				}
			}
			return e
		}
		f.put = c.Stor
		f.rename = c.Rename
		f.remove = c.Delete
		f.open = func(s string) (io.ReadCloser, error) { return c.Retr(s) }
	case "sftp":
		expected, _, _, _, e := ssh.ParseAuthorizedKey([]byte(p.HostKey))
		if e != nil {
			return f, invalid
		}
		auth := ssh.Password(p.Password)
		if p.PrivateKey != "" {
			signer, e := ssh.ParsePrivateKey([]byte(p.PrivateKey))
			if e != nil {
				return f, invalid
			}
			auth = ssh.PublicKeys(signer)
		}
		c, e := dial("tcp", addr)
		if e != nil {
			return f, e
		}
		conn, ch, req, e := ssh.NewClientConn(c, addr, &ssh.ClientConfig{User: p.Username, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			if subtle.ConstantTimeCompare(k.Marshal(), expected.Marshal()) != 1 {
				return invalid
			}
			return nil
		}})
		if e != nil {
			c.Close()
			return f, e
		}
		sc := ssh.NewClient(conn, ch, req)
		fs, e := sftp.NewClient(sc)
		if e != nil {
			sc.Close()
			return f, e
		}
		f.close = func() { fs.Close(); sc.Close() }
		f.list = func(s string) ([]entry, error) { return infos(fs.ReadDir(s)) }
		f.mkdir = func(s string) error { return ensureDir(fs.Mkdir(s), func() (os.FileInfo, error) { return fs.Stat(s) }) }
		f.put = func(s string, r io.Reader) error {
			w, e := fs.OpenFile(s, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
			if e != nil {
				return e
			}
			return copyFile(w, r)
		}
		f.open = func(s string) (io.ReadCloser, error) { return fs.Open(s) }
		f.rename = fs.Rename
		f.remove = fs.Remove
	case "smb":
		if p.Share == "." || !validPath(p.Share) || strings.Contains(p.Share, "/") {
			return f, invalid
		}
		domain, user, ok := strings.Cut(p.Username, "\\")
		if !ok {
			user = p.Username
			domain = ""
		}
		c, e := dial("tcp", addr)
		if e != nil {
			return f, e
		}
		d := smb2.Dialer{Negotiator: smb2.Negotiator{RequireMessageSigning: true}, Initiator: &smb2.NTLMInitiator{Domain: domain, User: user, Password: p.Password}}
		session, e := d.DialContext(ctx, c)
		if e != nil {
			c.Close()
			return f, e
		}
		fs, e := session.Mount(p.Share)
		if e != nil {
			session.Logoff()
			c.Close()
			return f, e
		}
		f.close = func() { fs.Umount(); session.Logoff(); c.Close() }
		f.list = func(s string) ([]entry, error) { return infos(fs.ReadDir(s)) }
		f.mkdir = func(s string) error {
			return ensureDir(fs.Mkdir(s, 0700), func() (os.FileInfo, error) { return fs.Stat(s) })
		}
		f.put = func(s string, r io.Reader) error {
			w, e := fs.OpenFile(s, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				return e
			}
			return copyFile(w, r)
		}
		f.open = func(s string) (io.ReadCloser, error) { return fs.Open(s) }
		f.rename = fs.Rename
		f.remove = fs.Remove
	case "nfs":
		if p.Port != 2049 || !strings.HasPrefix(p.Share, "/") || (p.Share != "/" && !validPath(p.Share[1:])) {
			return f, invalid
		}
		m, e := nfs.DialMount(p.IP, 0)
		if e != nil {
			return f, e
		}
		a := rpc.NewAuthUnix("adms", 65534, 65534)
		a.Gids = 65534
		v, e := m.Mount(p.Share, a.Auth())
		if e != nil {
			m.Close()
			return f, e
		}
		f.close = func() { v.Close(); m.Unmount(); m.Close() }
		f.list = func(s string) ([]entry, error) {
			rows, e := v.ReadDirPlus(s)
			if e != nil || len(rows) > 4098 {
				return nil, errors.Join(e, invalid)
			}
			out := make([]entry, 0, len(rows))
			for _, r := range rows {
				out = append(out, entry{r.Name(), r.IsDir(), r.Size()})
			}
			return out, nil
		}
		f.mkdir = func(s string) error {
			_, e := v.Mkdir(s, 0700)
			return ensureDir(e, func() (os.FileInfo, error) { i, _, e := v.Lookup(s); return i, e })
		}
		f.put = func(s string, r io.Reader) error {
			w, e := v.OpenFile(s, 0600)
			if e != nil {
				return e
			}
			return copyFile(w, r)
		}
		f.open = func(s string) (io.ReadCloser, error) { return v.Open(s) }
		f.rename = v.Rename
		f.remove = v.Remove
	default:
		return f, invalid
	}
	return f, nil
}

func ensureDir(e error, stat func() (os.FileInfo, error)) error {
	if e != nil {
		if i, err := stat(); err == nil && i.IsDir() {
			return nil
		}
	}
	return e
}

const outputLimit = 256 << 10

type limitedOutput struct {
	buf       strings.Builder
	truncated bool
}

func (b *limitedOutput) String() string { return b.buf.String() }
func (b *limitedOutput) Write(data []byte) (int, error) {
	// 持续排空两个输出管道，保留各自的前缀，并向调用方明确报告截断。
	keep := min(len(data), outputLimit-b.buf.Len())
	_, _ = b.buf.Write(data[:keep])
	b.truncated = b.truncated || keep < len(data)
	return len(data), nil
}
func winShell(ctx context.Context, p plan, w io.Writer) error {
	if p.Action != "run" || p.Command == "" || len(p.Command) > 8192 || len(p.Stdin) > 64<<10 {
		return invalid
	}
	ep := winrm.NewEndpoint(p.IP, p.Port, true, false, nil, nil, nil, 30*time.Second)
	ep.TLSServerName = p.Identity
	if ep.TLSServerName == "" {
		ep.TLSServerName = p.IP
	}
	params := *winrm.DefaultParameters
	params.TransportDecorator = func() winrm.Transporter {
		return winrm.NewClientNTLMWithDial(func(_, dest string) (net.Conn, error) {
			if dest != net.JoinHostPort(p.IP, strconv.Itoa(p.Port)) {
				return nil, invalid
			}
			d := net.Dialer{Timeout: 10 * time.Second}
			return d.DialContext(ctx, "tcp", dest)
		})
	}
	c, e := winrm.NewClientWithParameters(ep, p.Username, p.Password, &params)
	if e != nil {
		return e
	}
	var stdout, stderr limitedOutput
	code, e := c.RunWithContextWithInput(ctx, p.Command, &stdout, &stderr, strings.NewReader(p.Stdin))
	if e != nil {
		return e
	}
	return json.NewEncoder(w).Encode(reply{OK: true, ExitCode: &code, StdoutTruncated: stdout.truncated, StderrTruncated: stderr.truncated, Stdout: stdout.String(), Stderr: stderr.String()})
}
