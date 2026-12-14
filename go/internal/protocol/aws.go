package protocol

import (
	"fmt"
	"regexp"
	"time"
)

// AWS read-only discovery on the hub (SPEC §18).

// AWSSettings is the hub's AWS connection. No secrets: credentials come
// from the hub's environment (or its EC2 instance role).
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
	InstanceID string     `json:"instanceId"`
	Region     string     `json:"region"`
	Name       string     `json:"name,omitempty"`
	State      string     `json:"state"` // pending | running | stopping | stopped | shutting-down | terminated
	Type       string     `json:"type,omitempty"`
	Arch       string     `json:"arch,omitempty"`
	Platform   string     `json:"platform,omitempty"`
	PrivateIP  string     `json:"privateIp,omitempty"`
	PublicIP   string     `json:"publicIp,omitempty"`
	ImageID    string     `json:"imageId,omitempty"`
	LaunchTime *time.Time `json:"launchTime,omitempty"`
	// SSMStatus: Session Manager ping status (Online, ConnectionLost,
	// Inactive); empty when the instance isn't managed by SSM.
	SSMStatus       string `json:"ssmStatus,omitempty"`
	SSMAgentVersion string `json:"ssmAgentVersion,omitempty"`
	// MachineID: the enrolled Paddock machine running on this instance.
	MachineID string `json:"machineId,omitempty"`
}

// AWSStatus is GET /api/v1/aws.
type AWSStatus struct {
	Settings AWSSettings `json:"settings"`
	// Available: false when the hub runs with PADDOCK_OFFLINE.
	Available        bool              `json:"available"`
	CredentialSource string            `json:"credentialSource,omitempty"`
	Account          string            `json:"account,omitempty"`
	Arn              string            `json:"arn,omitempty"`
	LastRefresh      *time.Time        `json:"lastRefresh,omitempty"`
	Error            string            `json:"error,omitempty"`
	RegionErrors     map[string]string `json:"regionErrors,omitempty"`
	Instances        []AWSInstance     `json:"instances"`
}
