package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path"
	"strings"
	"time"
	"unicode"
)

// 单个 systemd Accept=yes 实例只处理一次已授权请求。文件正文紧跟定长请求头，不在内存中累积。
type plan struct {
	Management                                                                                    *resourceOp
	Protocol, IP, Identity, Username, Password, PrivateKey, HostKey, Share, Action, Path, Command string
	Database, AuthSource, ServerName, Warehouse, Schema, Account, Stdin                                                                               string
	Port                                                                                          int
	Size                                                                                          int64
}
type entry struct {
	Name      string `json:"name"`
	Directory bool   `json:"directory"`
	Size      int64  `json:"size"`
}
type reply struct {
	OK              bool    `json:"ok"`
	Entries         *[]entry `json:"entries,omitempty"`
	Size            *int64  `json:"size,omitempty"`
	ExitCode        *int    `json:"exitCode,omitempty"`
	StdoutTruncated bool    `json:"stdoutTruncated,omitempty"`
	StderrTruncated bool    `json:"stderrTruncated,omitempty"`
	Stdout, Stderr  string  `json:",omitempty"`
}
type remoteFS struct {
	list   func(string) ([]entry, error)
	mkdir  func(string) error
	put    func(string, io.Reader) error
	open   func(string) (io.ReadCloser, error)
	rename func(string, string) error
	remove func(string) error
	close  func()
}

const maxSize = 500 << 20

var invalid = errors.New("请求无效")

func validPath(p string) bool {
	if !fs.ValidPath(p) || len(p) > 4096 || strings.ContainsAny(p, "\\:") || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return false
	}
	for _, v := range strings.Split(p, "/") {
		if len(v) > 255 {
			return false
		}
	}
	return true
}
func readPlan(r io.Reader) (plan, error) {
	var p plan
	var n uint32
	if binary.Read(r, binary.BigEndian, &n) != nil || n == 0 || n > 192<<10 {
		return p, invalid
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return p, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil || d.Decode(&struct{}{}) != io.EOF {
		return p, invalid
	}
	if p.Action == "capabilities" || p.Action == "workspace_status" {
		if p != (plan{Action: p.Action}) {
			return p, invalid
		}
		return p, nil
	}
	ip, err := netip.ParseAddr(p.IP)
	if err != nil || ip != ip.Unmap() || ip.Zone() != "" || ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || p.Port < 1 || p.Port > 65535 || ((p.Path != "" || (p.Protocol != "winrm" && databaseEngines[p.Protocol].Agent == "")) && !validPath(p.Path)) || p.Size < 0 || p.Size > maxSize || strings.ContainsAny(p.Username+p.Password, "\r\n\x00") {
		return p, invalid
	}
	return p, nil
}
func serve(r io.Reader, w io.Writer) error {
	b := bufio.NewReader(r)
	p, err := readPlan(b)
	if err != nil {
		return err
	}
	if p.Action == "workspace_status" { return invalid }
	if p.Action == "capabilities" {
		return json.NewEncoder(w).Encode(map[string]any{"ok": true, "apiVersion": 1, "protocols": []string{"ftp", "sftp", "smb", "nfs", "winrm"}})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if databaseEngines[p.Protocol].Agent != "" {
		if p.Action != "database_test" {
			return invalid
		}
		return databaseProbe(ctx, p, w)
	}
	if p.Database != "" || p.AuthSource != "" || p.ServerName!="" || p.Warehouse!="" || p.Schema!="" || p.Account!="" {
		return invalid
	}
	if p.Protocol == "winrm" {
		if p.Action != "run" {
			return winResource(ctx, p, w)
		}
		if p.Management != nil {
			return invalid
		}
		return winShell(ctx, p, w)
	}
	f, err := connect(ctx, p)
	if err != nil {
		return err
	}
	defer f.close()
	return operate(b, w, p, f)
}
func operate(b *bufio.Reader, w io.Writer, p plan, f remoteFS) error {
	var err error
	res := reply{OK: true}
	name := p.Path
	switch p.Action {
	case "list":
		rows, err := f.list(name)
		if err != nil {
			return err
		}
		entries := make([]entry, 0)
		for _, row := range rows {
			if row.Name == "." || !validPath(row.Name) || strings.Contains(row.Name, "/") {
				continue
			}
			if len(entries) >= 4096 {
				return invalid
			}
			entries = append(entries, row)
		}
		res.Entries = &entries
	case "mkdir":
		if p.Path == "." {
			return invalid
		}
		if err = f.mkdir(name); err != nil {
			return err
		}
	case "upload":
		if p.Path == "." {
			return invalid
		}
		var nonce [16]byte
		if _, err = rand.Read(nonce[:]); err != nil {
			return err
		}
		tmp := path.Join(path.Dir(name), ".adms-"+hex.EncodeToString(nonce[:])+".part")
		defer f.remove(tmp)
		lr := &io.LimitedReader{R: b, N: p.Size}
		if err = f.put(tmp, lr); err != nil {
			return err
		}
		marker, e := b.ReadByte()
		if lr.N != 0 || e != nil || marker != 0xa5 {
			return invalid
		}
		if err = f.rename(tmp, name); err != nil {
			return err
		}
		res.Size = &p.Size
	case "download":
		src, e := f.open(name)
		if e != nil {
			return e
		}
		defer src.Close()
		if err = json.NewEncoder(w).Encode(res); err != nil {
			return err
		}
		return sendDownload(w, src)

	default:
		return invalid
	}
	return json.NewEncoder(w).Encode(res)
}

// 下载帧以大端长度开头，0 表示已完整读完；缺少结束帧的文件不能使用。
func sendDownload(w io.Writer, src io.Reader) error {
	var chunk [32768]byte
	var total int64
	for {
		n, e := src.Read(chunk[:])
		total += int64(n)
		if total > maxSize {
			return io.ErrShortBuffer
		}
		if n > 0 {
			if err := binary.Write(w, binary.BigEndian, uint32(n)); err != nil {
				return err
			}
			if _, err := w.Write(chunk[:n]); err != nil {
				return err
			}
		}
		if e == io.EOF {
			return binary.Write(w, binary.BigEndian, uint32(0))
		}
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
}

type countedWriter struct {
	io.Writer
	started bool
}

func (w *countedWriter) Write(p []byte) (int, error) { w.started = true; return w.Writer.Write(p) }
// 长会话独占一个已由 systemd 按 RDaemon 身份保护的 socket。首次授权帧有独立时限。
type workspaceReader struct{ net.Conn }

func (r workspaceReader) Read(p []byte) (int, error) {
	if err := r.SetReadDeadline(time.Now().Add(6 * time.Minute)); err != nil { return 0, err }
	return r.Conn.Read(p)
}

func serveWorkspace(conn net.Conn) error {
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil { return err }
	// 用同一个 Reader 保留首帧之后已经读入的字节，再为后续操作刷新空闲期限。
	reader := bufio.NewReader(conn)
	p, err := readPlan(reader)
	if err != nil { return err }
	if p.Action == "workspace_status" {return json.NewEncoder(conn).Encode(map[string]any{"ok":true,"apiVersion":1,"service":"database-workspace"})}
	if p.Action != "database_open" { return invalid }
	buffered, err := reader.Peek(reader.Buffered())
	if err != nil { return err }
	return databaseWorkspace(context.Background(), p, io.MultiReader(bytes.NewReader(buffered), workspaceReader{conn}), conn)
}

func main() {
 if len(os.Args)==2 && os.Args[1]=="--redis-agent" {runRedisAgent(os.Stdin,os.Stdout); return}
	if len(os.Args) == 2 && os.Args[1] == "--database-workspace" {
		conn, err := net.FileConn(os.Stdin)
		if err != nil { os.Exit(1) }
		err = serveWorkspace(conn)
		conn.Close()
		if err != nil { os.Exit(1) }
		return
	}
	w := &countedWriter{Writer: os.Stdout}
	if err := serve(os.Stdin, w); err != nil {
		if !w.started {
			_ = json.NewEncoder(os.Stdout).Encode(reply{})
		}
		os.Exit(1)
	}
}
