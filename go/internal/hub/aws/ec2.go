package aws

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

type ec2Item struct {
	InstanceID string    `xml:"instanceId"`
	ImageID    string    `xml:"imageId"`
	KeyName    string    `xml:"keyName"`
	State      string    `xml:"instanceState>name"`
	Type       string    `xml:"instanceType"`
	Arch       string    `xml:"architecture"`
	Platform   string    `xml:"platformDetails"`
	PrivateIP  string    `xml:"privateIpAddress"`
	PublicIP   string    `xml:"ipAddress"`
	LaunchTime time.Time `xml:"launchTime"`
	Tags       []struct {
		Key   string `xml:"key"`
		Value string `xml:"value"`
	} `xml:"tagSet>item"`
}

// describeInstances lists every instance in a region (all pages).
func describeInstances(ctx context.Context, hc *http.Client, c Credentials, endpoint, region string, now time.Time) ([]protocol.AWSInstance, error) {
	var out []protocol.AWSInstance
	next := ""
	for page := 0; page < 100; page++ {
		form := url.Values{"Action": {"DescribeInstances"}, "Version": {"2016-11-15"}, "MaxResults": {"1000"}}
		if next != "" {
			form.Set("NextToken", next)
		}
		body, err := query(ctx, hc, c, endpoint, region, "ec2", form, now)
		if err != nil {
			return nil, err
		}
		var v struct {
			Reservations []struct {
				Instances []ec2Item `xml:"instancesSet>item"`
			} `xml:"reservationSet>item"`
			NextToken string `xml:"nextToken"`
		}
		if err := xml.Unmarshal(body, &v); err != nil {
			return nil, err
		}
		for _, r := range v.Reservations {
			for _, i := range r.Instances {
				inst := protocol.AWSInstance{InstanceID: i.InstanceID, Region: region, State: i.State, Type: i.Type,
					Arch: i.Arch, Platform: i.Platform, PrivateIP: i.PrivateIP, PublicIP: i.PublicIP, ImageID: i.ImageID, KeyName: i.KeyName}
				if !i.LaunchTime.IsZero() {
					t := i.LaunchTime
					inst.LaunchTime = &t
				}
				for _, t := range i.Tags {
					if t.Key == "Name" {
						inst.Name = t.Value
					}
				}
				out = append(out, inst)
			}
		}
		if v.NextToken == "" {
			return out, nil
		}
		next = v.NextToken
	}
	return out, nil
}

type ssmInfo struct {
	Ping         string
	AgentVersion string
	OS           string // "Ubuntu 24.04", "Amazon Linux 2023", "Microsoft Windows Server 2022 Datacenter …"
}

// describeSSM: Session Manager status per instance in a region.
func describeSSM(ctx context.Context, hc *http.Client, c Credentials, endpoint, region string, now time.Time) (map[string]ssmInfo, error) {
	out := map[string]ssmInfo{}
	next := ""
	for page := 0; page < 100; page++ {
		in := map[string]any{"MaxResults": 50}
		if next != "" {
			in["NextToken"] = next
		}
		body, err := jsonCall(ctx, hc, c, endpoint, region, "ssm", "AmazonSSM.DescribeInstanceInformation", in, now)
		if err != nil {
			return nil, err
		}
		var v struct {
			InstanceInformationList []struct {
				InstanceId, PingStatus, AgentVersion        string
				PlatformName, PlatformVersion, PlatformType string
			}
			NextToken string
		}
		if err := json.Unmarshal(body, &v); err != nil {
			return nil, err
		}
		for _, i := range v.InstanceInformationList {
			os := strings.TrimSpace(i.PlatformName)
			// Windows' PlatformName already carries the edition; its version is a build number.
			if v := strings.TrimSpace(i.PlatformVersion); v != "" && i.PlatformType != "Windows" && !strings.Contains(os, v) {
				os = strings.TrimSpace(os + " " + v)
			}
			out[i.InstanceId] = ssmInfo{i.PingStatus, i.AgentVersion, os}
		}
		if v.NextToken == "" {
			return out, nil
		}
		next = v.NextToken
	}
	return out, nil
}

// callerIdentity: the account and ARN the hub acts as.
func callerIdentity(ctx context.Context, hc *http.Client, c Credentials, endpoint, region string, now time.Time) (account, arn string, err error) {
	body, err := query(ctx, hc, c, endpoint, region, "sts", url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}}, now)
	if err != nil {
		return "", "", err
	}
	var v struct {
		Account string `xml:"GetCallerIdentityResult>Account"`
		Arn     string `xml:"GetCallerIdentityResult>Arn"`
	}
	err = xml.Unmarshal(body, &v)
	return v.Account, v.Arn, err
}
