package protocol

import (
	"fmt"
	"regexp"
	"time"
)

// AWS read-only discovery on the hub (SPEC §18).

// AWSSettings is the hub's AWS connection. No secrets: credentials come
// from what an admin gave the hub (AWSCredentialsRequest), else the hub's
// environment, else its EC2 instance role.
type AWSSettings struct {
	Enabled bool     `json:"enabled"`
	Regions []string `json:"regions"`
	// RoleARN: assume this role (read-only policy) with the base credentials.
	RoleARN    string `json:"roleArn,omitempty"`
	ExternalID string `json:"externalId,omitempty"`
}

var (
	awsRegionRe   = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d{1,2}$`)
	awsRoleRe     = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]{1,512}$`)
	awsExternalRe = regexp.MustCompile(`^[\w+=,.@:/-]+$`)
)

func (s AWSSettings) Validate() error {
	if s.Enabled && len(s.Regions) == 0 {
		return fmt.Errorf("choose at least one region")
	}
	if len(s.Regions) > 40 {
		return fmt.Errorf("too many regions")
	}
	seen := map[string]bool{}
	for _, r := range s.Regions {
		if !awsRegionRe.MatchString(r) || seen[r] {
			return fmt.Errorf("region %q", r)
		}
		seen[r] = true
	}
	if s.RoleARN != "" && !awsRoleRe.MatchString(s.RoleARN) {
		return fmt.Errorf("role ARN %q (arn:aws:iam::<account>:role/<name>)", s.RoleARN)
	}
	if s.ExternalID != "" && (len(s.ExternalID) < 2 || len(s.ExternalID) > 1224 || !awsExternalRe.MatchString(s.ExternalID)) {
		return fmt.Errorf("external ID: 2-1224 letters, digits or +=,.@:/-")
	}
	return nil
}

// AWSInstance is one EC2 instance as discovered.
type AWSInstance struct {
	InstanceID string `json:"instanceId"`
	Region     string `json:"region"`
	Name       string `json:"name,omitempty"`
	State      string `json:"state"` // pending | running | stopping | stopped | shutting-down | terminated
	Type       string `json:"type,omitempty"`
	Arch       string `json:"arch,omitempty"`
	Platform   string `json:"platform,omitempty"`
	PrivateIP  string `json:"privateIp,omitempty"`
	PublicIP   string `json:"publicIp,omitempty"`
	ImageID    string `json:"imageId,omitempty"`
	// KeyName: the EC2 key pair it was launched with (a name, never key
	// material), so the app can pick the matching key from the vault.
	KeyName    string     `json:"keyName,omitempty"`
	LaunchTime *time.Time `json:"launchTime,omitempty"`
	// SSMStatus: Session Manager ping status (Online, ConnectionLost,
	// Inactive); empty when the instance isn't managed by SSM.
	SSMStatus       string `json:"ssmStatus,omitempty"`
	SSMAgentVersion string `json:"ssmAgentVersion,omitempty"`
	// OSName: the operating system Session Manager reports ("Ubuntu 24.04",
	// "Amazon Linux 2023"); empty when the instance isn't managed by SSM.
	OSName string `json:"osName,omitempty"`
	// MachineID: the enrolled Paddock machine running on this instance.
	MachineID string `json:"machineId,omitempty"`
}

// AWSStatus is GET /api/v1/aws.
type AWSStatus struct {
	Settings AWSSettings `json:"settings"`
	// Available: false when the hub runs with PADDOCK_OFFLINE.
	Available        bool   `json:"available"`
	CredentialSource string `json:"credentialSource,omitempty"`
	// HubCredentials: what an admin gave the hub, if anything (never the secret).
	HubCredentials *AWSHubCredentials `json:"hubCredentials,omitempty"`
	Account        string             `json:"account,omitempty"`
	Arn            string             `json:"arn,omitempty"`
	LastRefresh    *time.Time         `json:"lastRefresh,omitempty"`
	Error          string             `json:"error,omitempty"`
	RegionErrors   map[string]string  `json:"regionErrors,omitempty"`
	Instances      []AWSInstance      `json:"instances"`
}

// AWS credentials an admin gives the hub (PUT /api/v1/aws/credentials).
const (
	// AWSCredAccessKey: a long-term access key, stored on the hub (0600).
	AWSCredAccessKey = "accessKey"
	// AWSCredSession: temporary credentials from an admin Mac's signed-in
	// session, kept in memory only and renewed by that Mac.
	AWSCredSession = "session"
)

type AWSCredentialsRequest struct {
	Kind            string     `json:"kind"`
	Label           string     `json:"label"` // the profile they came from
	AccessKeyID     string     `json:"accessKeyId"`
	SecretAccessKey string     `json:"secretAccessKey"`
	SessionToken    string     `json:"sessionToken,omitempty"`
	Expiration      *time.Time `json:"expiration,omitempty"`
}

var awsKeyIDRe = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)

func (r AWSCredentialsRequest) Validate(now time.Time) error {
	if r.Kind != AWSCredAccessKey && r.Kind != AWSCredSession {
		return fmt.Errorf("kind: accessKey or session")
	}
	if l := len(r.Label); l == 0 || l > 64 {
		return fmt.Errorf("label: 1 to 64 characters")
	}
	if !awsKeyIDRe.MatchString(r.AccessKeyID) {
		return fmt.Errorf("access key ID")
	}
	if l := len(r.SecretAccessKey); l < 16 || l > 128 {
		return fmt.Errorf("secret access key")
	}
	if len(r.SessionToken) > 8192 {
		return fmt.Errorf("session token too long")
	}
	if r.Kind == AWSCredSession {
		if r.SessionToken == "" || r.Expiration == nil {
			return fmt.Errorf("a session needs its token and expiration")
		}
		if !r.Expiration.After(now) || r.Expiration.After(now.Add(36*time.Hour)) {
			return fmt.Errorf("expiration: in the future, within 36 hours")
		}
	}
	return nil
}

// AWSHubCredentials describes credentials an admin gave the hub.
type AWSHubCredentials struct {
	Kind      string     `json:"kind"`
	Label     string     `json:"label"`
	KeyHint   string     `json:"keyHint"` // last 4 characters of the access key ID
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	SetBy     string     `json:"setBy"`
	SetAt     time.Time  `json:"setAt"`
}
