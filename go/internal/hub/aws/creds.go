package aws

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Where credentials come from, in order (SPEC §18): what an admin gave the
// hub (an access key, stored 0600, or a signed-in session pushed from an
// admin Mac, in memory only), the hub's environment (AWS_ACCESS_KEY_ID /
// AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN, each with a _FILE variant),
// then the EC2 instance role (IMDSv2). With a role ARN set, those base
// credentials assume that role (with the external ID).

type provider struct {
	// given: credentials an admin gave the hub (checked first).
	given   func(now time.Time) (Credentials, string, error)
	getenv  func(string) string
	imdsURL string // http://169.254.169.254 (tests override)
	sts     func(region string) string
	client  *http.Client

	mu     sync.Mutex
	cached Credentials
	source string
}

func (p *provider) base(ctx context.Context) (Credentials, string, error) {
	if id := p.getenv("AWS_ACCESS_KEY_ID"); id != "" {
		sec := p.getenv("AWS_SECRET_ACCESS_KEY")
		if sec == "" {
			return Credentials{}, "", errors.New("AWS_ACCESS_KEY_ID is set but AWS_SECRET_ACCESS_KEY isn't")
		}
		return Credentials{AccessKeyID: id, SecretAccessKey: sec, SessionToken: p.getenv("AWS_SESSION_TOKEN")}, "environment", nil
	}
	c, err := p.imds(ctx)
	if err != nil {
		return Credentials{}, "", fmt.Errorf("no AWS credentials: set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY for the hub, or run it on EC2 with an instance role (%v)", err)
	}
	return c, "instance role", nil
}

// imds reads the instance role's credentials with IMDSv2 (token first).
func (p *provider) imds(ctx context.Context) (Credentials, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "PUT", p.imdsURL+"/latest/api/token", nil)
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "300")
	tok, err := p.read(req)
	if err != nil {
		return Credentials{}, errors.New("not on EC2 (no instance metadata)")
	}
	get := func(path string) (string, error) {
		r, _ := http.NewRequestWithContext(ctx, "GET", p.imdsURL+path, nil)
		r.Header.Set("X-aws-ec2-metadata-token", tok)
		return p.read(r)
	}
	role, err := get("/latest/meta-data/iam/security-credentials/")
	if err != nil || strings.TrimSpace(role) == "" {
		return Credentials{}, errors.New("this EC2 instance has no IAM role")
	}
	raw, err := get("/latest/meta-data/iam/security-credentials/" + strings.TrimSpace(strings.SplitN(role, "\n", 2)[0]))
	if err != nil {
		return Credentials{}, err
	}
	var v struct {
		AccessKeyId, SecretAccessKey, Token string
		Expiration                          time.Time
	}
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return Credentials{}, err
	}
	return Credentials{AccessKeyID: v.AccessKeyId, SecretAccessKey: v.SecretAccessKey, SessionToken: v.Token, Expires: v.Expiration}, nil
}

func (p *provider) read(r *http.Request) (string, error) {
	resp, err := p.client.Do(r)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("%s: %d", r.URL.Path, resp.StatusCode)
	}
	return string(b), nil
}

// credentials returns cached credentials or fetches new ones; with a role
// ARN, the role's credentials (AssumeRole, 1 hour).
func (p *provider) credentials(ctx context.Context, s Settings, now time.Time) (Credentials, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cached.valid(now) {
		return p.cached, p.source, nil
	}
	c, src, err := Credentials{}, "", error(nil)
	if p.given != nil {
		c, src, err = p.given(now)
	}
	if err == nil && src == "" {
		c, src, err = p.base(ctx)
	}
	if err != nil {
		return Credentials{}, "", err
	}
	if s.RoleARN != "" {
		c, err = p.assumeRole(ctx, c, s, now)
		if err != nil {
			return Credentials{}, "", fmt.Errorf("assume %s: %w", s.RoleARN, err)
		}
		src += ", assuming " + s.RoleARN
	}
	p.cached, p.source = c, src
	return c, src, nil
}

func (p *provider) forget() {
	p.mu.Lock()
	p.cached = Credentials{}
	p.mu.Unlock()
}

func (p *provider) assumeRole(ctx context.Context, base Credentials, s Settings, now time.Time) (Credentials, error) {
	form := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {s.RoleARN},
		"RoleSessionName": {"paddock-hub"}, "DurationSeconds": {"3600"}}
	if s.ExternalID != "" {
		form.Set("ExternalId", s.ExternalID)
	}
	region := s.Regions[0]
	body, err := query(ctx, p.client, base, p.sts(region), region, "sts", form, now)
	if err != nil {
		return Credentials{}, err
	}
	var v struct {
		Result struct {
			Credentials struct {
				AccessKeyId, SecretAccessKey, SessionToken string
				Expiration                                 time.Time
			}
		} `xml:"AssumeRoleResult"`
	}
	if err := xml.Unmarshal(body, &v); err != nil {
		return Credentials{}, err
	}
	c := v.Result.Credentials
	return Credentials{AccessKeyID: c.AccessKeyId, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken, Expires: c.Expiration}, nil
}

// query calls an AWS Query API (form POST) and returns the XML body.
func query(ctx context.Context, hc *http.Client, c Credentials, endpoint, region, service string, form url.Values, now time.Time) ([]byte, error) {
	body := []byte(form.Encode())
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint+"/", strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	sign(req, body, c, region, service, now)
	return do(hc, req)
}

// jsonCall calls an AWS JSON 1.1 API (X-Amz-Target).
func jsonCall(ctx context.Context, hc *http.Client, c Credentials, endpoint, region, service, target string, in any, now time.Time) ([]byte, error) {
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint+"/", strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", target)
	sign(req, body, c, region, service, now)
	return do(hc, req)
}

func do(hc *http.Client, req *http.Request) ([]byte, error) {
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode != 200 {
		return nil, apiError(resp.StatusCode, b)
	}
	return b, nil
}

// apiError keeps AWS's code and message (never request details).
func apiError(status int, b []byte) error {
	var x struct {
		Code    string `xml:"Errors>Error>Code"`
		Message string `xml:"Errors>Error>Message"`
		Code2   string `xml:"Error>Code"`
		Msg2    string `xml:"Error>Message"`
	}
	if xml.Unmarshal(b, &x) == nil && (x.Code != "" || x.Code2 != "") {
		return fmt.Errorf("%s: %s", x.Code+x.Code2, x.Message+x.Msg2)
	}
	var j struct {
		Type    string `json:"__type"`
		Message string `json:"message"`
	}
	if json.Unmarshal(b, &j) == nil && j.Type != "" {
		return fmt.Errorf("%s: %s", j.Type[strings.LastIndex(j.Type, "#")+1:], j.Message)
	}
	return fmt.Errorf("AWS returned %d", status)
}
