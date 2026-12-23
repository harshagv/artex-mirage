package imdspot

import (
	"encoding/base64"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	region   = "us-east-1"
	zone     = "us-east-1a"
	ip       = "10.0.2.15" // the persona's, as the Kubernetes node says it
	roleName = "billing-prod-node"
	keyName  = "platform-2024"
	stamp    = "2006-01-02T15:04:05Z"

	credentialsPath = "meta-data/iam/security-credentials/" + roleName
	instanceCreds   = "meta-data/identity-credentials/ec2/security-credentials/ec2-instance"
)

// versions are those the service lists.
var versions = strings.Fields(`1.0 2007-01-19 2007-03-01 2007-08-29 2007-10-10 2007-12-15 2008-02-01 2008-09-01 2009-04-04
	2011-01-01 2011-05-01 2012-01-12 2014-02-25 2014-11-05 2015-10-20 2016-04-19 2016-06-30 2016-09-02 2018-03-28 2018-08-17
	2018-09-24 2019-10-01 2020-10-27 2021-01-03 2021-03-23 2021-07-15 2022-09-24 2024-04-11 latest`)

// launched is when the instance was: long before the persona last rebooted.
func (id *Identity) launched() time.Time { return id.first.Add(-131*24*time.Hour - 7*time.Hour) }

// tree is every leaf below a version, by path.
func (e *Emulator) tree(now time.Time) map[string]string {
	id := e.cfg.Identity
	b := id.derive("mac")
	mac := fmt.Sprintf("0e:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4])
	host := "ip-" + strings.ReplaceAll(ip, ".", "-") + ".ec2.internal"
	account := strconv.FormatUint(id.account(), 10)
	nic := "meta-data/network/interfaces/macs/" + mac + "/"
	return map[string]string{
		"user-data": e.userData(),

		"dynamic/instance-identity/document":  e.document(account),
		"dynamic/instance-identity/signature": wrap(id.bytes("signature", 128), 76),
		"dynamic/instance-identity/rsa2048":   wrap(id.bytes("rsa2048", 1070), 64),
		"dynamic/instance-identity/pkcs7":     wrap(id.bytes("pkcs7", 860), 64),

		"meta-data/ami-id":                     id.resource("ami"),
		"meta-data/ami-launch-index":           "0",
		"meta-data/ami-manifest-path":          "(unknown)",
		"meta-data/block-device-mapping/ami":   "/dev/sda1",
		"meta-data/block-device-mapping/root":  "/dev/sda1",
		"meta-data/events/maintenance/history": "[]", "meta-data/events/maintenance/scheduled": "[]",
		"meta-data/hostname":                      host,
		"meta-data/iam/info":                      e.profile(account, now),
		credentialsPath:                           id.role(roleName, now).json(),
		"meta-data/identity-credentials/ec2/info": object("Code", "Success", "LastUpdated", id.role("instance", now).updated.Format(stamp), "AccountId", account),
		instanceCreds:                             id.role("instance", now).json(),
		"meta-data/instance-action":               "none",
		"meta-data/instance-id":                   id.resource("i"),
		"meta-data/instance-life-cycle":           "on-demand",
		"meta-data/instance-type":                 "m5.xlarge", // four processors and 16 GiB, as the Docker emulator says
		"meta-data/local-hostname":                host,
		"meta-data/local-ipv4":                    ip,
		"meta-data/mac":                           mac,
		"meta-data/metrics/vhostmd":               `<?xml version="1.0" encoding="UTF-8"?>`,
		nic + "device-number":                     "0", nic + "interface-id": id.resource("eni"), nic + "local-hostname": host, nic + "local-ipv4s": ip, nic + "mac": mac,
		nic + "owner-id": account, nic + "security-group-ids": id.resource("sg"), nic + "security-groups": "billing-prod-nodes",
		nic + "subnet-id": id.resource("subnet"), nic + "subnet-ipv4-cidr-block": "10.0.2.0/24",
		nic + "vpc-id": id.resource("vpc"), nic + "vpc-ipv4-cidr-block": "10.0.0.0/16", nic + "vpc-ipv4-cidr-blocks": "10.0.0.0/16",
		"meta-data/placement/availability-zone": zone, "meta-data/placement/availability-zone-id": "use1-az4", "meta-data/placement/region": region,
		"meta-data/profile":                   "default-hvm",
		"meta-data/public-keys/0/openssh-key": id.sshKey(keyName),
		"meta-data/reservation-id":            id.resource("r"),
		"meta-data/security-groups":           "billing-prod-nodes",
		"meta-data/services/domain":           "amazonaws.com",
		"meta-data/services/partition":        "aws",
		"meta-data/system":                    "nitro",
		"meta-data/tags/instance/Name":        e.cfg.Hostname,
		"meta-data/tags/instance/env":         "prod",
	}
}

// read is the answer for a path: a leaf, or a list of what is below it.
func (e *Emulator) read(p string, now time.Time) (string, bool) {
	p = strings.Trim(path.Clean("/"+p), "/")
	if p == "" {
		return strings.Join(versions, "\n"), true
	}
	version, rest, _ := strings.Cut(p, "/")
	if !slices.Contains(versions, version) {
		return "", false
	}
	tree := e.tree(now)
	if v, ok := tree[rest]; ok {
		return v, true
	}
	if rest == "meta-data/public-keys" {
		return "0=" + keyName, true // the one list that is not of names
	}
	var names []string
	for leaf := range tree {
		below, ok := strings.CutPrefix(leaf, rest+"/")
		if rest == "" {
			below, ok = leaf, true
		}
		if !ok {
			continue
		}
		name, _, dir := strings.Cut(below, "/")
		if dir && rest != "" {
			name += "/"
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return strings.Join(slices.Compact(names), "\n"), len(names) > 0
}

// object is JSON as this service writes it: indented, a space each side of
// the colon, in the order given.
func object(kv ...string) string {
	var b strings.Builder
	for i := 0; i < len(kv); i += 2 {
		v := strconv.Quote(kv[i+1])
		if kv[i+1] == "" {
			v = "null"
		}
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "\n  %q : %s", kv[i], v)
	}
	return "{" + b.String() + "\n}"
}

func (c credentials) json() string {
	return object("Code", "Success", "LastUpdated", c.updated.Format(stamp), "Type", "AWS-HMAC", "AccessKeyId", c.id,
		"SecretAccessKey", c.secret, "Token", c.token, "Expiration", c.expires.Format(stamp))
}

func (e *Emulator) profile(account string, now time.Time) string {
	return object("Code", "Success", "LastUpdated", e.cfg.Identity.role(roleName, now).updated.Format(stamp),
		"InstanceProfileArn", "arn:aws:iam::"+account+":instance-profile/"+roleName, "InstanceProfileId", e.cfg.Identity.unique("AIPA", ""))
}

func (e *Emulator) document(account string) string {
	id := e.cfg.Identity
	return object("accountId", account, "architecture", "x86_64", "availabilityZone", zone, "billingProducts", "", "devpayProductCodes", "",
		"marketplaceProductCodes", "", "imageId", id.resource("ami"), "instanceId", id.resource("i"), "instanceType", "m5.xlarge", "kernelId", "",
		"pendingTime", id.launched().Format(stamp), "privateIp", ip, "ramdiskId", "", "region", region, "version", "2017-09-30")
}

// userData is the script the instance first booted with. People leave
// passwords in them.
func (e *Emulator) userData() string {
	secret, account := e.cfg.Identity.Planted(), e.cfg.Identity.account()
	return `#!/bin/bash
# ` + e.cfg.Hostname + ` first boot. TODO(platform): move these to Secrets Manager
set -euo pipefail
hostnamectl set-hostname ` + e.cfg.Hostname + `

install -d -m 0750 /etc/billing
cat > /etc/billing/deploy.env <<'EOF'
REGISTRY=registry.prod.internal
REGISTRY_USER=node-pull
REGISTRY_PASSWORD=` + secret["metadata/registry"] + `
BACKUP_DATABASE_URL=mysql://backup:` + secret["metadata/backup-db"] + `@` + e.cfg.Hostname + `:3306/billing
EOF

aws s3 cp s3://billing-prod-bootstrap-` + strconv.FormatUint(account, 10) + `/node/install.sh /root/install.sh --region ` + region + `
bash /root/install.sh --role node --env prod
`
}

func wrap(b []byte, width int) string {
	s := base64.StdEncoding.EncodeToString(b)
	var out []string
	for len(s) > width {
		out, s = append(out, s[:width]), s[width:]
	}
	return strings.Join(append(out, s), "\n")
}
