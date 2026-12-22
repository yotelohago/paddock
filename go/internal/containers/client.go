package containers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxBody caps what one Engine API answer may be (a fleet-size safety net).
const maxBody = 32 << 20

// Client speaks the Engine API on one unix socket (unversioned paths: both
// engines serve them at their current API version).
type Client struct {
	Socket string
	http   *http.Client
}

func NewClient(socket string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns:    4,
		IdleConnTimeout: 30 * time.Second,
	}
	return &Client{Socket: socket, http: &http.Client{Transport: tr}}
}

// APIError is a non-2xx answer with the engine's message.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("engine answered %d", e.Status)
	}
	return e.Message
}

// IsNotFound: the engine has no such container or image.
func IsNotFound(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values) (*http.Response, error) {
	u := "http://engine" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return nil, &APIError{Status: resp.StatusCode, Message: apiMessage(b)}
	}
	return resp, nil
}

// apiMessage pulls {"message": "..."} out of an error body.
func apiMessage(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.Index(s, `"message":"`); i >= 0 {
		rest := s[i+len(`"message":"`):]
		if j := strings.Index(rest, `"`); j >= 0 {
			return clipText(strings.ReplaceAll(rest[:j], `\n`, " "), 300)
		}
	}
	if i := strings.Index(s, `"message": "`); i >= 0 {
		rest := s[i+len(`"message": "`):]
		if j := strings.Index(rest, `"`); j >= 0 {
			return clipText(rest[:j], 300)
		}
	}
	return clipText(s, 300)
}

// Get reads a JSON (or log) answer.
func (c *Client) Get(ctx context.Context, path string, q url.Values) ([]byte, error) {
	resp, err := c.do(ctx, http.MethodGet, path, q)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBody {
		return nil, errors.New("the engine's answer is too large")
	}
	return b, nil
}

// Post sends an action; a streamed answer (image pull progress) goes to out.
func (c *Client) Post(ctx context.Context, path string, q url.Values, out func([]byte)) error {
	return c.send(ctx, http.MethodPost, path, q, out)
}

// Delete removes a container or image.
func (c *Client) Delete(ctx context.Context, path string, q url.Values, out func([]byte)) error {
	return c.send(ctx, http.MethodDelete, path, q, out)
}

func (c *Client) send(ctx context.Context, method, path string, q url.Values, out func([]byte)) error {
	resp, err := c.do(ctx, method, path, q)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 && out != nil {
			out(append([]byte(nil), buf[:n]...))
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Ping is true when something answers /_ping on the socket.
func (c *Client) Ping(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	b, err := c.Get(ctx, "/_ping", nil)
	return err == nil && strings.TrimSpace(string(b)) == "OK"
}
