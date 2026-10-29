package bus

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func newFake(t *testing.T, handle func(args []string) []byte) (*Conn, <-chan []string) {
	t.Helper()
	client, server := net.Pipe()
	args := make(chan []string, 16)
	go func() {
		defer server.Close()
		r := bufio.NewReader(server)
		for {
			got, err := readCommand(r)
			if err != nil {
				return
			}
			select {
			case args <- got:
			default:
			}
			reply := handle(got)
			if reply == nil {
				return
			}
			if _, err := server.Write(reply); err != nil {
				return
			}
		}
	}()
	c := &Conn{c: client, r: bufio.NewReader(client), host: "pipe"}
	t.Cleanup(func() { _ = client.Close() })
	return c, args
}

func readCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) < 2 || line[0] != '*' {
		return nil, fmt.Errorf("bad array header %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		head, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		head = strings.TrimRight(head, "\r\n")
		if len(head) < 2 || head[0] != '$' {
			return nil, fmt.Errorf("bad bulk header %q", head)
		}
		size, err := strconv.Atoi(head[1:])
		if err != nil {
			return nil, err
		}
		buf := make([]byte, size+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		out = append(out, string(buf[:size]))
	}
	return out, nil
}

func TestDoDecodesReplies(t *testing.T) {
	c, _ := newFake(t, func(args []string) []byte {
		switch args[0] {
		case "PING":
			return []byte("+PONG\r\n")
		case "GET":
			return []byte("$5\r\nhello\r\n")
		case "INCR":
			return []byte(":7\r\n")
		case "LIST":
			return []byte("*3\r\n$3\r\nfoo\r\n$-1\r\n:2\r\n")
		case "EMPTY":
			return []byte("$-1\r\n")
		}
		return []byte("-ERR unknown\r\n")
	})
	ctx := context.Background()

	if v, err := c.Do(ctx, "PING"); err != nil || v != "PONG" {
		t.Fatalf("PING = %#v, %v", v, err)
	}
	if v, err := c.Do(ctx, "GET", "k"); err != nil || v != "hello" {
		t.Fatalf("GET = %#v, %v", v, err)
	}
	if v, err := c.Do(ctx, "INCR", "k"); err != nil || v != int64(7) {
		t.Fatalf("INCR = %#v, %v", v, err)
	}
	v, err := c.Do(ctx, "LIST")
	if err != nil {
		t.Fatalf("LIST: %v", err)
	}
	arr, ok := v.([]any)
	if !ok || len(arr) != 3 {
		t.Fatalf("LIST = %#v", v)
	}
	if arr[0] != "foo" || arr[1] != nil || arr[2] != int64(2) {
		t.Fatalf("LIST elements = %#v", arr)
	}
	if v, err := c.Do(ctx, "EMPTY"); err != nil || v != nil {
		t.Fatalf("EMPTY = %#v, %v", v, err)
	}
}

func TestDoErrorReply(t *testing.T) {
	c, _ := newFake(t, func([]string) []byte { return []byte("-ERR boom\r\n") })
	_, err := c.Do(context.Background(), "X")
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
}

func TestDoEncodesCommand(t *testing.T) {
	c, args := newFake(t, func([]string) []byte { return []byte("+OK\r\n") })
	if _, err := c.Do(context.Background(), "SET", "k", "v"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-args:
		want := []string{"SET", "k", "v"}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("args = %#v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("server received no command")
	}
}

func TestDoHonorsContextCancel(t *testing.T) {
	c, _ := newFake(t, func([]string) []byte {
		time.Sleep(2 * time.Second)
		return []byte("+LATE\r\n")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := c.Do(ctx, "PING")
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancel took %v", elapsed)
	}
}

func TestDoRejectsOversizedReply(t *testing.T) {
	c, _ := newFake(t, func([]string) []byte { return []byte("$2000000\r\n") })
	_, err := c.Do(context.Background(), "GET")
	if !errors.Is(err, ErrReplyTooLarge) {
		t.Fatalf("err = %v", err)
	}
}

func TestDoRejectsOversizedArray(t *testing.T) {
	c, _ := newFake(t, func([]string) []byte { return []byte("*100000\r\n") })
	_, err := c.Do(context.Background(), "LRANGE")
	if !errors.Is(err, ErrReplyTooLarge) {
		t.Fatalf("err = %v", err)
	}
}

func TestCompareAndDelete(t *testing.T) {
	var mu sync.Mutex
	kv := map[string]string{"lease": "owner-a"}
	var calls [][]string
	c, _ := newFake(t, func(args []string) []byte {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, append([]string(nil), args...))
		if len(args) != 5 || args[0] != "EVAL" {
			return []byte("-ERR expected EVAL\r\n")
		}
		if kv[args[3]] == args[4] {
			delete(kv, args[3])
			return []byte(":1\r\n")
		}
		return []byte(":0\r\n")
	})
	ctx := context.Background()

	deleted, err := c.CompareAndDelete(ctx, "lease", "owner-b")
	if err != nil || deleted {
		t.Fatalf("mismatch = %v, %v", deleted, err)
	}
	mu.Lock()
	if kv["lease"] != "owner-a" {
		mu.Unlock()
		t.Fatalf("mismatched delete removed the key")
	}
	mu.Unlock()

	deleted, err = c.CompareAndDelete(ctx, "lease", "owner-a")
	if err != nil || !deleted {
		t.Fatalf("match = %v, %v", deleted, err)
	}
	mu.Lock()
	_, survives := kv["lease"]
	mu.Unlock()
	if survives {
		t.Fatal("matching delete left the key alive")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("EVAL calls = %d", len(calls))
	}
	want := [][]string{
		{"EVAL", compareAndDeleteScript, "1", "lease", "owner-b"},
		{"EVAL", compareAndDeleteScript, "1", "lease", "owner-a"},
	}
	for i := range want {
		if strings.Join(calls[i], "|") != strings.Join(want[i], "|") {
			t.Fatalf("EVAL args[%d] = %#v", i, calls[i])
		}
	}
}

func TestDialErrorRedactsPassword(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	u, err := url.Parse("redis://user:supersecret@127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Dial(ctx, u)
	if err == nil {
		t.Fatal("expected dial error")
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("password leaked: %v", err)
	}
}

func TestDialRejectsBadScheme(t *testing.T) {
	u, err := url.Parse("http://127.0.0.1:6379")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Dial(context.Background(), u)
	if err == nil || !strings.Contains(err.Error(), "scheme") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("dial error echoed the URL: %v", err)
	}
}

func TestDialRejectsNilURL(t *testing.T) {
	_, err := Dial(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("err = %v", err)
	}
}

func TestDialAcceptsRediss(t *testing.T) {
	u, err := url.Parse("rediss://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Dial(context.Background(), u)
	if err == nil || strings.Contains(err.Error(), "scheme") {
		t.Fatalf("rediss should reach the dialer, err = %v", err)
	}
}
