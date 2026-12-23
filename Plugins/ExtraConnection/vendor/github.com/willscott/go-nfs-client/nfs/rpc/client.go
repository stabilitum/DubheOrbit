// Copyright © 2017 VMware, Inc. All Rights Reserved.
// SPDX-License-Identifier: BSD-2-Clause
package rpc

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/willscott/go-nfs-client/nfs/util"
	"github.com/willscott/go-nfs-client/nfs/xdr"
)

const (
	MsgAccepted = iota
	MsgDenied
)

const (
	Success = iota
	ProgUnavail
	ProgMismatch
	ProcUnavail
	GarbageArgs
	SystemErr
)

const (
	RpcMismatch = iota
)

var xid uint32

func init() {
	// seed the XID (which is set by the client)
	xid = rand.New(rand.NewSource(time.Now().UnixNano())).Uint32()
}

var DefaultReadTimeout = time.Second * 5

type Client struct {
	*tcpTransport
	sync.Mutex
	network    string
	addr       string
	privileged bool

	closed  bool
	replies map[uint32]chan io.ReadSeeker
}

func isAddrInUse(err error) bool {
	if er, ok := (err.(*net.OpError)); ok {
		if syser, ok := er.Err.(*os.SyscallError); ok {
			return syser.Err == syscall.EADDRINUSE
		}
	}
	return false
}

func DialTCP(network string, addr string, privileged bool) (*Client, error) {
	c := &Client{
		network:    network,
		addr:       addr,
		privileged: privileged,
		replies:    make(map[uint32]chan io.ReadSeeker),
	}
	if t, err := c.connect(); err != nil {
		return nil, err
	} else {
		c.tcpTransport = t
	}
	go c.receive()
	return c, nil
}

func (c *Client) pickLdr() *net.TCPAddr {
	if c.privileged {
		r1 := rand.New(rand.NewSource(time.Now().UnixNano()))
		p := r1.Intn(1023) + 1
		return &net.TCPAddr{Port: p}
	}

	// let the kernel choose a free ephemeral port.
	return nil
}

type message struct {
	Xid     uint32
	Msgtype uint32
	Body    interface{}
}

func (c *Client) receive() {
	for {
		c.Lock()
		if c.closed {
			c.Unlock()
			break
		}
		t := c.tcpTransport
		c.Unlock()
		if t == nil {
			var err error
			t, err = c.connect()
			if err != nil {
				time.Sleep(time.Millisecond * 100)
				continue
			}
			c.Lock()
			c.tcpTransport = t
			c.Unlock()
		}
		res, err := t.recv()
		if err != nil {
			util.Debugf("nfs rpc: recv got error: %s", err)
			c.disconnect()
			continue
		}
		xid, err := xdr.ReadUint32(res)
		if err != nil {
			c.disconnect()
			continue
		}

		c.Lock()
		r, ok := c.replies[xid]
		if ok {
			// 延迟或重复的回复不能阻塞整个接收器；与断开操作共用同一把锁。
			select {
			case r <- res:
			default:
			}
		}
		c.Unlock()
		if !ok {
			util.Errorf("received unexpected response with xid: %x", xid)
		}
	}
}

func (c *Client) connect() (*tcpTransport, error) {
	a, err := net.ResolveTCPAddr(c.network, c.addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTCP(a.Network(), c.pickLdr(), a)
	for err != nil && isAddrInUse(err) && c.privileged {
		// bind error, pick a new port
		conn, err = net.DialTCP(a.Network(), c.pickLdr(), a)
	}
	if err != nil {
		return nil, err
	}
	util.Debugf("connected with local %s -> remote %s", conn.LocalAddr(), c.addr)
	return &tcpTransport{
		r:  bufio.NewReader(conn),
		wc: conn,
	}, nil
}

func (c *Client) disconnect() {
	c.Lock()
	defer c.Unlock()
	if c.tcpTransport != nil {
		c.tcpTransport.Close()
		c.tcpTransport = nil
	}
	for xid, r := range c.replies {
		delete(c.replies, xid)
		close(r)
	}
}

func (c *Client) Close() {
	c.Lock()
	c.closed = true
	c.Unlock()
	c.disconnect()
}

func (c *Client) Call(call interface{}) (io.ReadSeeker, error) {
	msg := &message{
		Xid:  atomic.AddUint32(&xid, 1),
		Body: call,
	}
	w := new(bytes.Buffer)
	if err := xdr.Write(w, msg); err != nil {
		return nil, err
	}

	retries := 0
	garbage := false
retry:
	retries++
	if retries > 100 {
		return nil, errors.New("disconnected")
	}

	c.Lock()
	if c.tcpTransport == nil {
		c.Unlock()
		time.Sleep(time.Millisecond * 100)
		goto retry
	}
	if _, err := c.Write(w.Bytes()); err != nil {
		c.Unlock()
		c.disconnect()
		goto retry
	}
	reply := make(chan io.ReadSeeker, 1)
	c.replies[msg.Xid] = reply
	c.Unlock()

	var res io.ReadSeeker
	select {
	case res = <-reply:
	case <-time.After(DefaultReadTimeout):
	}

	c.Lock()
	delete(c.replies, msg.Xid)
	c.Unlock()

	if res == nil {
		goto retry
	}

	mtype, err := xdr.ReadUint32(res)
	if err != nil {
		return nil, err
	}
	if mtype != 1 {
		return nil, fmt.Errorf("message as not a reply: %d", mtype)
	}

	status, err := xdr.ReadUint32(res)
	if err != nil {
		return nil, err
	}

	switch status {
	case MsgAccepted:

		// padding
		_, err = xdr.ReadUint32(res)
		if err != nil {
			return nil, err
		}

		opaque_len, err := xdr.ReadUint32(res)
		if err != nil {
			return nil, err
		}

		if opaque_len > 400 {
			return nil, errors.New("RPC 验证字段过长")
		}
		_, err = res.Seek(int64((opaque_len+3)&^3), io.SeekCurrent)
		if err != nil {
			return nil, err
		}

		acceptStatus, err := xdr.ReadUint32(res)
		if err != nil {
			return nil, err
		}

		switch acceptStatus {
		case Success:
			return res, nil
		case ProgUnavail:
			return nil, fmt.Errorf("rpc: PROG_UNAVAIL - server does not recognize the program number")
		case ProgMismatch:
			return nil, fmt.Errorf("rpc: PROG_MISMATCH - program version does not exist on the server")
		case ProcUnavail:
			return nil, fmt.Errorf("rpc: PROC_UNAVAIL - unrecognized procedure number")
		case GarbageArgs:
			// emulate Linux behaviour for GARBAGE_ARGS
			if !garbage {
				util.Debugf("Retrying on GARBAGE_ARGS per linux semantics")
				garbage = true
				goto retry
			}

			return nil, fmt.Errorf("rpc: GARBAGE_ARGS - rpc arguments cannot be XDR decoded")
		case SystemErr:
			return nil, fmt.Errorf("rpc: SYSTEM_ERR - unknown error on server")
		default:
			return nil, fmt.Errorf("rpc: unknown accepted status error: %d", acceptStatus)
		}

	case MsgDenied:
		rejectStatus, err := xdr.ReadUint32(res)
		if err != nil {
			return nil, err
		}
		switch rejectStatus {
		case RpcMismatch:

		default:
			return nil, fmt.Errorf("rejectedStatus was not valid: %d", rejectStatus)
		}

	default:
		return nil, fmt.Errorf("rejectedStatus was not valid: %d", status)
	}

	return nil, errors.New("服务端拒绝 RPC 请求")
}
