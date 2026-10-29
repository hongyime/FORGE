// Package bus is FORGE's minimal RESP client. It speaks just enough of the
// Redis protocol for the distributed task queue and adds no dependency beyond
// the standard library. Every reply and command is size-bounded, every call
// honors its context, and dialing takes a caller-parsed URL and never echoes
// it in errors.
package bus

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxReplyBytes   = 1 << 20
	maxCommandBytes = 1 << 20
	maxArrayLen     = 4096
	maxReplyDepth   = 8
	defaultPort     = "6379"
)

// ErrReplyTooLarge reports a reply that exceeded the 1 MiB read bound.
var ErrReplyTooLarge = errors.New("bus: reply exceeds 1 MiB limit")

const compareAndDeleteScript = "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) else return 0 end"

// Conn is a single RESP connection. Do serializes commands, so a Conn may be
// shared by goroutines; a dedicated connection per caller still avoids head of
// line blocking on long blocking reads.
type Conn struct {
	mu   sync.Mutex
	c    net.Conn
	r    *bufio.Reader
	host string
}

// Dial connects to an already-parsed redis:// or rediss:// URL. Userinfo is
// used for AUTH and the path for SELECT; neither is retained or included in
// returned errors. Callers parse the URL once so a malformed value is caught
// before any credential can reach an error string.
func Dial(ctx context.Context, u *url.URL) (*Conn, error) {
	if u == nil {
		return nil, errors.New("bus: missing redis url")
	}
	switch u.Scheme {
	case "redis", "rediss":
	default:
		return nil, errors.New("bus: unsupported scheme")
	}
	if u.Hostname() == "" {
		return nil, errors.New("bus: url has no host")
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), defaultPort)
	}

	d := &net.Dialer{}
	var raw net.Conn
	var err error
	if u.Scheme == "rediss" {
		td := &tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: u.Hostname()}}
		raw, err = td.DialContext(ctx, "tcp", host)
	} else {
		raw, err = d.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, fmt.Errorf("bus: dial %s: %w", host, err)
	}

	c := &Conn{c: raw, r: bufio.NewReaderSize(raw, 4096), host: host}
	if pw, ok := u.User.Password(); ok {
		args := []string{"AUTH", pw}
		if name := u.User.Username(); name != "" {
			args = []string{"AUTH", name, pw}
		}
		if _, err := c.Do(ctx, args...); err != nil {
			raw.Close()
			return nil, fmt.Errorf("bus: auth: %w", err)
		}
	}
	if db := strings.TrimPrefix(u.Path, "/"); db != "" {
		if _, err := c.Do(ctx, "SELECT", db); err != nil {
			raw.Close()
			return nil, fmt.Errorf("bus: select db: %w", err)
		}
	}
	return c, nil
}

// Close closes the underlying connection. It is safe on a nil Conn.
func (c *Conn) Close() error {
	if c == nil || c.c == nil {
		return nil
	}
	return c.c.Close()
}

// Do sends one command and returns its reply. Reply types map to string (bulk
// or simple string), int64 (integer), []any (array), nil (nil bulk/array), and
// a non-nil error (RESP error reply or transport failure).
func (c *Conn) Do(ctx context.Context, args ...string) (any, error) {
	if c == nil {
		return nil, fmt.Errorf("bus: nil connection")
	}
	if len(args) == 0 {
		return nil, fmt.Errorf("bus: empty command")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	done, err := c.arm(ctx)
	if err != nil {
		return nil, err
	}
	defer done()

	if err := c.writeCommand(args); err != nil {
		return nil, err
	}
	return c.readReply(0)
}

// LPush pushes values onto the head of key.
func (c *Conn) LPush(ctx context.Context, key string, values ...string) error {
	args := append([]string{"LPUSH", key}, values...)
	if _, err := c.Do(ctx, args...); err != nil {
		return err
	}
	return nil
}

// BRPop pops one value from key, waiting up to timeout. ok is false on timeout.
func (c *Conn) BRPop(ctx context.Context, key string, timeout time.Duration) (value string, ok bool, err error) {
	v, err := c.Do(ctx, "BRPOP", key, strconv.Itoa(seconds(timeout)))
	if err != nil {
		return "", false, err
	}
	if v == nil {
		return "", false, nil
	}
	arr, isArray := v.([]any)
	if !isArray || len(arr) != 2 {
		return "", false, fmt.Errorf("bus: unexpected BRPOP reply")
	}
	s, isString := arr[1].(string)
	if !isString {
		return "", false, fmt.Errorf("bus: unexpected BRPOP value")
	}
	return s, true, nil
}

// BRPopLPush atomically moves one value from src to dst, waiting up to timeout.
// ok is false on timeout.
func (c *Conn) BRPopLPush(ctx context.Context, src, dst string, timeout time.Duration) (value string, ok bool, err error) {
	v, err := c.Do(ctx, "BRPOPLPUSH", src, dst, strconv.Itoa(seconds(timeout)))
	if err != nil {
		return "", false, err
	}
	if v == nil {
		return "", false, nil
	}
	s, isString := v.(string)
	if !isString {
		return "", false, fmt.Errorf("bus: unexpected BRPOPLPUSH value")
	}
	return s, true, nil
}

// RPopLPush atomically moves one value from src to dst. ok is false when src is
// empty.
func (c *Conn) RPopLPush(ctx context.Context, src, dst string) (value string, ok bool, err error) {
	v, err := c.Do(ctx, "RPOPLPUSH", src, dst)
	if err != nil {
		return "", false, err
	}
	if v == nil {
		return "", false, nil
	}
	s, isString := v.(string)
	if !isString {
		return "", false, fmt.Errorf("bus: unexpected RPOPLPUSH value")
	}
	return s, true, nil
}

// LRem removes up to count occurrences of value from the list at key.
func (c *Conn) LRem(ctx context.Context, key, value string, count int) (int64, error) {
	v, err := c.Do(ctx, "LREM", key, strconv.Itoa(count), value)
	if err != nil {
		return 0, err
	}
	n, isInt := v.(int64)
	if !isInt {
		return 0, fmt.Errorf("bus: unexpected LREM reply")
	}
	return n, nil
}

// SAdd adds members to a set and returns how many were new.
func (c *Conn) SAdd(ctx context.Context, key string, members ...string) (int64, error) {
	v, err := c.Do(ctx, append([]string{"SADD", key}, members...)...)
	if err != nil {
		return 0, err
	}
	n, isInt := v.(int64)
	if !isInt {
		return 0, fmt.Errorf("bus: unexpected SADD reply")
	}
	return n, nil
}

// SRem removes members from a set and returns how many were removed.
func (c *Conn) SRem(ctx context.Context, key string, members ...string) (int64, error) {
	v, err := c.Do(ctx, append([]string{"SREM", key}, members...)...)
	if err != nil {
		return 0, err
	}
	n, isInt := v.(int64)
	if !isInt {
		return 0, fmt.Errorf("bus: unexpected SREM reply")
	}
	return n, nil
}

// SMembers returns the members of a set.
func (c *Conn) SMembers(ctx context.Context, key string) ([]string, error) {
	v, err := c.Do(ctx, "SMEMBERS", key)
	if err != nil {
		return nil, err
	}
	arr, isArray := v.([]any)
	if !isArray {
		return nil, fmt.Errorf("bus: unexpected SMEMBERS reply")
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, isString := item.(string)
		if !isString {
			return nil, fmt.Errorf("bus: unexpected SMEMBERS member")
		}
		out = append(out, s)
	}
	return out, nil
}

// SetEX sets key with a TTL.
func (c *Conn) SetEX(ctx context.Context, key, value string, ttl time.Duration) error {
	_, err := c.Do(ctx, "SET", key, value, "EX", strconv.Itoa(seconds(ttl)))
	return err
}

// SetNXEX sets key only when it does not exist, with a TTL. It reports whether
// this caller won the key.
func (c *Conn) SetNXEX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	v, err := c.Do(ctx, "SET", key, value, "NX", "EX", strconv.Itoa(seconds(ttl)))
	if err != nil {
		return false, err
	}
	if v == nil {
		return false, nil
	}
	s, isString := v.(string)
	if !isString || s != "OK" {
		return false, fmt.Errorf("bus: unexpected SET reply")
	}
	return true, nil
}

// CompareAndDelete deletes key only when it still holds value, returning
// whether this caller's value was the one removed.
func (c *Conn) CompareAndDelete(ctx context.Context, key, value string) (bool, error) {
	v, err := c.Do(ctx, "EVAL", compareAndDeleteScript, "1", key, value)
	if err != nil {
		return false, err
	}
	n, isInt := v.(int64)
	if !isInt {
		return false, fmt.Errorf("bus: unexpected EVAL reply")
	}
	return n > 0, nil
}

// Get returns the key's value and whether it existed.
func (c *Conn) Get(ctx context.Context, key string) (string, bool, error) {
	v, err := c.Do(ctx, "GET", key)
	if err != nil {
		return "", false, err
	}
	if v == nil {
		return "", false, nil
	}
	s, isString := v.(string)
	if !isString {
		return "", false, fmt.Errorf("bus: unexpected GET reply")
	}
	return s, true, nil
}

// Del deletes keys and returns how many existed.
func (c *Conn) Del(ctx context.Context, keys ...string) (int64, error) {
	v, err := c.Do(ctx, append([]string{"DEL"}, keys...)...)
	if err != nil {
		return 0, err
	}
	n, isInt := v.(int64)
	if !isInt {
		return 0, fmt.Errorf("bus: unexpected DEL reply")
	}
	return n, nil
}

// seconds converts a duration to a whole-second RESP argument, clamped to at
// least one second because Redis treats 0 as "block forever".
func seconds(d time.Duration) int {
	s := int(d / time.Second)
	if s < 1 {
		return 1
	}
	return s
}

// arm applies the context deadline and makes cancellation interrupt a blocking
// read. The returned func clears both.
func (c *Conn) arm(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.c.SetDeadline(dl)
	} else {
		_ = c.c.SetDeadline(time.Time{})
	}
	stop := context.AfterFunc(ctx, func() { _ = c.c.SetDeadline(time.Now()) })
	return func() {
		stop()
		_ = c.c.SetDeadline(time.Time{})
	}, nil
}

func (c *Conn) writeCommand(args []string) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		if b.Len()+len(a) > maxCommandBytes {
			return fmt.Errorf("bus: command exceeds %d byte limit", maxCommandBytes)
		}
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	_, err := c.c.Write(b.Bytes())
	return err
}

func (c *Conn) readReply(depth int) (any, error) {
	if depth > maxReplyDepth {
		return nil, fmt.Errorf("bus: reply nesting exceeds %d", maxReplyDepth)
	}
	line, err := c.readLine()
	if err != nil {
		return nil, err
	}
	if line == "" {
		return nil, fmt.Errorf("bus: empty reply line")
	}

	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, fmt.Errorf("bus: redis error: %s", line[1:])
	case ':':
		n, err := strconv.ParseInt(line[1:], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("bus: malformed integer reply")
		}
		return n, nil
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, fmt.Errorf("bus: malformed bulk length")
		}
		if n == -1 {
			return nil, nil
		}
		if n < 0 || n > maxReplyBytes {
			return nil, ErrReplyTooLarge
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(c.r, buf); err != nil {
			return nil, fmt.Errorf("bus: read bulk: %w", err)
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, fmt.Errorf("bus: malformed array length")
		}
		if n == -1 {
			return nil, nil
		}
		if n < 0 || n > maxArrayLen {
			return nil, ErrReplyTooLarge
		}
		out := make([]any, 0, n)
		for i := 0; i < n; i++ {
			v, err := c.readReply(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("bus: malformed reply prefix %q", line[0])
	}
}

func (c *Conn) readLine() (string, error) {
	var buf []byte
	for {
		frag, err := c.r.ReadSlice('\n')
		if len(buf)+len(frag) > maxReplyBytes {
			return "", ErrReplyTooLarge
		}
		buf = append(buf, frag...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return "", fmt.Errorf("bus: read line: %w", err)
	}
	return strings.TrimRight(string(buf), "\r\n"), nil
}
