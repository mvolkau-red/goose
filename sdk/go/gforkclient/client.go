// Stage 47C: Pure CGO_ENABLED=0 stdlib `0x474B` binary wire client (`sdk/go/gforkclient/client.go`).
package gforkclient

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	WireMagic    uint16 = 0x474B
	ReqHdrBytes         = 16
	RespHdrBytes        = 20
	MaxWireKey          = 65536
	MaxWireVal          = 4259916

	OpPing uint8 = 1
	OpGet  uint8 = 2
	OpSet  uint8 = 3
	OpDel  uint8 = 4
	OpIncr uint8 = 6
	OpLsn  uint8 = 7
	OpAuth uint8 = 16

	StatusOk       uint8 = 0
	StatusNotFound uint8 = 1
	StatusErr      uint8 = 2
)

type Response struct {
	Status uint8
	ReqID  uint32
	LSN    uint64
	Value  []byte
}

type Client struct {
	mu     sync.Mutex
	conn   net.Conn
	nextID uint32
}

func DialTCP(addr string, timeout time.Duration) (*Client, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &Client{conn: c, nextID: 1}, nil
}

func DialUnix(socketPath string, timeout time.Duration) (*Client, error) {
	c, err := net.DialTimeout("unix", socketPath, timeout)
	if err != nil {
		return nil, err
	}
	return &Client{conn: c, nextID: 1}, nil
}

func (c *Client) Close() error { return c.conn.Close() }

func (c *Client) Call(op uint8, key, val []byte) (Response, error) {
	if len(key) > MaxWireKey {
		return Response{}, fmt.Errorf("gfork_wire: key length %d exceeds max %d", len(key), MaxWireKey)
	}
	if len(val) > MaxWireVal {
		return Response{}, fmt.Errorf("gfork_wire: value length %d exceeds max %d", len(val), MaxWireVal)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rid := c.nextID
	c.nextID++
	buf := make([]byte, ReqHdrBytes+len(key)+len(val))
	binary.LittleEndian.PutUint16(buf[0:2], WireMagic)
	buf[2] = op
	buf[3] = 0
	binary.LittleEndian.PutUint32(buf[4:8], rid)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(len(key)))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(val)))
	copy(buf[ReqHdrBytes:], key)
	copy(buf[ReqHdrBytes+len(key):], val)
	if _, err := c.conn.Write(buf); err != nil {
		return Response{}, err
	}

	var rhdr [RespHdrBytes]byte
	if _, err := io.ReadFull(c.conn, rhdr[:]); err != nil {
		return Response{}, err
	}
	if binary.LittleEndian.Uint16(rhdr[0:2]) != WireMagic {
		return Response{}, errors.New("gfork_wire: bad magic")
	}
	rRid := binary.LittleEndian.Uint32(rhdr[4:8])
	if rRid != rid {
		return Response{}, fmt.Errorf("gfork_wire: req_id mismatch %d != %d", rRid, rid)
	}
	vlen := binary.LittleEndian.Uint32(rhdr[16:20])
	if vlen > MaxWireVal {
		return Response{}, fmt.Errorf("gfork_wire: value length %d exceeds max", vlen)
	}
	var payload []byte
	if vlen > 0 {
		payload = make([]byte, vlen)
		if _, err := io.ReadFull(c.conn, payload); err != nil {
			return Response{}, err
		}
	}
	return Response{
		Status: rhdr[2],
		ReqID:  rRid,
		LSN:    binary.LittleEndian.Uint64(rhdr[8:16]),
		Value:  payload,
	}, nil
}

func (c *Client) Ping() (string, error) {
	r, err := c.Call(OpPing, nil, nil)
	return string(r.Value), err
}

func (c *Client) Set(key string, val []byte) (Response, error) {
	return c.Call(OpSet, []byte(key), val)
}

func (c *Client) Get(key string) ([]byte, bool, error) {
	r, err := c.Call(OpGet, []byte(key), nil)
	if err != nil {
		return nil, false, err
	}
	if r.Status == StatusOk {
		return r.Value, true, nil
	}
	if r.Status == StatusNotFound {
		return nil, false, nil
	}
	return nil, false, fmt.Errorf("gfork_wire: server error (%d): %s", r.Status, string(r.Value))
}

func (c *Client) Del(key string) (Response, error) {
	return c.Call(OpDel, []byte(key), nil)
}

func (c *Client) Auth(token string) (Response, error) {
	return c.Call(OpAuth, []byte(token), nil)
}
