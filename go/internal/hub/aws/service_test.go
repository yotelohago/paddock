package aws

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeAWS answers EC2 (two pages), SSM, STS and IMDSv2 like the real APIs.
func fakeAWS(t *testing.T, calls *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch {
		case r.URL.Path == "/latest/api/token" && r.Method == "PUT":
			io.WriteString(w, "imds-token")
			return
		case strings.HasPrefix(r.URL.Path, "/latest/meta-data/iam/security-credentials/"):
			if r.Header.Get("X-aws-ec2-metadata-token") != "imds-token" {
				w.WriteHeader(401)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/") {
				io.WriteString(w, "hub-role")
			} else {
				io.WriteString(w, `{"AccessKeyId":"ASIAROLE","SecretAccessKey":"s","Token":"t","Expiration":"2099-01-01T00:00:00Z"}`)
			}
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=") {
			w.WriteHeader(403)
			io.WriteString(w, `<Response><Errors><Error><Code>MissingAuthenticationToken</Code><Message>no</Message></Error></Errors></Response>`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-Amz-Target") == "AmazonSSM.DescribeInstanceInformation" {
			io.WriteString(w, `{"InstanceInformationList":[{"InstanceId":"i-0000000000000000a","PingStatus":"Online","AgentVersion":"3.3.0","PlatformName":"Ubuntu","PlatformVersion":"24.04","PlatformType":"Linux"}]}`)
			return
		}
		form, _ := url.ParseQuery(string(b))
		switch form.Get("Action") {
		case "GetCallerIdentity":
			io.WriteString(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:sts::123456789012:assumed-role/paddock/paddock-hub</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case "AssumeRole":
			if form.Get("ExternalId") != "ext-123" {
				w.WriteHeader(403)
				io.WriteString(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>bad external id</Message></Error></ErrorResponse>`)
				return
			}
			io.WriteString(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIAASSUMED</AccessKeyId><SecretAccessKey>s2</SecretAccessKey><SessionToken>t2</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`)
		case "DescribeInstances":
			if form.Get("NextToken") == "" {
				io.WriteString(w, `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-0000000000000000a</instanceId><instanceState><name>running</name></instanceState><instanceType>t4g.small</instanceType><keyName>example-keypair</keyName><architecture>arm64</architecture><platformDetails>Linux/UNIX</platformDetails><privateIpAddress>10.0.1.5</privateIpAddress><tagSet><item><key>Name</key><value>web-1</value></item></tagSet></item></instancesSet></item></reservationSet><nextToken>p2</nextToken></DescribeInstancesResponse>`)
			} else {
				io.WriteString(w, `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-0000000000000000b</instanceId><instanceState><name>stopped</name></instanceState><privateIpAddress>10.0.1.6</privateIpAddress></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`)
			}
		default:
			w.WriteHeader(400)
		}
	}))
}

func TestDiscovery(t *testing.T) {
	var calls atomic.Int32
	srv := fakeAWS(t, &calls)
	defer srv.Close()
	env := map[string]string{}
	s, err := New(t.TempDir(), func(k string) string { return env[k] }, false)
	if err != nil {
		t.Fatal(err)
	}
	s.Endpoint = func(string, string) string { return srv.URL }
	s.prov.imdsURL = srv.URL
	s.Machines = func(context.Context) map[string]string {
		return map[string]string{"id:i-0000000000000000a": "m-web", "ip:10.0.1.6": "m-old"}
	}
	ctx := context.Background()

	// Disabled: nothing is called.
	s.Refresh(ctx)
	if calls.Load() != 0 {
		t.Fatal("called AWS while disabled")
	}
	if err := s.PutSettings(Settings{Enabled: true, Regions: []string{"us-east-1"}, RoleARN: "arn:aws:iam::123456789012:role/paddock", ExternalID: "wrong"}); err != nil {
		t.Fatal(err)
	}
	s.Refresh(ctx)
	if st := s.Status(); !strings.Contains(st.Error, "AccessDenied") {
		t.Fatalf("wrong external id: %+v", st)
	}

	// Instance role (IMDSv2) → AssumeRole with the external id → both pages.
	s.PutSettings(Settings{Enabled: true, Regions: []string{"us-east-1"}, RoleARN: "arn:aws:iam::123456789012:role/paddock", ExternalID: "ext-123"})
	s.Refresh(ctx)
	st := s.Status()
	if st.Error != "" || st.Account != "123456789012" || !strings.Contains(st.CredentialSource, "instance role, assuming") {
		t.Fatalf("status %+v", st)
	}
	if len(st.Instances) != 2 || st.Instances[0].Name != "" || st.Instances[1].Name != "web-1" {
		t.Fatalf("instances %+v", st.Instances)
	}
	web := st.Instances[1]
	if web.SSMStatus != "Online" || web.OSName != "Ubuntu 24.04" || web.MachineID != "m-web" || web.Arch != "arm64" || web.State != "running" || web.KeyName != "example-keypair" {
		t.Fatalf("web %+v", web)
	}
	if st.Instances[0].MachineID != "m-old" {
		t.Fatal("private IP fallback match")
	}
	if state, at, ok := s.InstanceState("m-web"); !ok || state != "running" || !at.Equal(*st.LastRefresh) {
		t.Fatalf("InstanceState(m-web) = %q %v %v", state, at, ok)
	}
	if _, _, ok := s.InstanceState("m-elsewhere"); ok {
		t.Fatal("a machine that isn't an instance has a cloud state")
	}

	// Offline hubs never call AWS.
	off, _ := New(t.TempDir(), func(string) string { return "" }, true)
	off.PutSettings(Settings{Enabled: true, Regions: []string{"us-east-1"}})
	before := calls.Load()
	off.Refresh(ctx)
	if calls.Load() != before || off.Status().Available {
		t.Fatal("offline hub called AWS")
	}
}

func TestEnvironmentCredentialsAndValidation(t *testing.T) {
	p := &provider{getenv: func(k string) string {
		return map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "sec"}[k]
	}, client: http.DefaultClient}
	c, src, err := p.base(context.Background())
	if err != nil || src != "environment" || c.AccessKeyID != "AKIA" {
		t.Fatal(c, src, err)
	}
	for _, bad := range []Settings{{Enabled: true}, {Regions: []string{"us east"}}, {Regions: []string{"us-east-1"}, RoleARN: "arn:aws:iam::1:role/x"},
		{Regions: []string{"us-east-1"}, ExternalID: "a b"}} {
		if bad.Validate() == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if (Settings{Enabled: true, Regions: []string{"eu-west-1", "us-gov-west-1"}}).Validate() != nil {
		t.Fatal("valid regions refused")
	}
	_ = time.Now
}
