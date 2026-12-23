// Package cloudmeta reads a request to a cloud's instance metadata service:
// which cloud it is meant for, and what it asks for. An attacker who does not
// know where they are tries several.
//
// The emulator records it and the ATT&CK mapping classifies from it, so the
// two cannot read one request differently. It is a pure function of the
// method and the path. It opens nothing and dials nothing.
package cloudmeta

import (
	"net/url"
	"path"
	"strings"
)

// What a request can ask for.
const (
	Credentials  = "credentials"   // keys or a token that work elsewhere
	UserData     = "user_data"     // boot scripts and attributes, where people leave secrets
	SessionToken = "session_token" // what a later read is made with
	Network      = "network"
	Identity     = "identity" // a signed statement of which machine this is
	Instance     = "instance" // anything else about the machine
)

// Request is what a method and a path ask for. Both are empty for a path
// that is no cloud's.
type Request struct{ Cloud, What string }

// ParseLine reads a request line as it is recorded: method, space, target.
func ParseLine(line string) Request {
	method, target, _ := strings.Cut(line, " ")
	target, _, _ = strings.Cut(target, " ")
	u, err := url.ParseRequestURI(target) // as a server does: //x is a path
	if err != nil {
		return Request{}
	}
	return Parse(method, u.Path)
}

// Parse reads a method and a decoded path.
func Parse(method, p string) Request {
	part := strings.Split(strings.Trim(strings.ToLower(path.Clean("/"+p)), "/"), "/")
	at := func(i int) string {
		if i < len(part) {
			return part[i]
		}
		return ""
	}
	has := func(names ...string) bool {
		for _, x := range part[1:] {
			for _, n := range names {
				if x == n {
					return true
				}
			}
		}
		return false
	}
	switch at(0) {
	case "computemetadata": // Google
		switch {
		case has("token", "identity"):
			return Request{"gcp", Credentials}
		case has("attributes"):
			return Request{"gcp", UserData}
		case has("network-interfaces"):
			return Request{"gcp", Network}
		}
		return Request{"gcp", Instance}
	case "metadata":
		if strings.HasPrefix(at(1), "v1") {
			switch {
			case has("user-data"):
				return Request{"digitalocean", UserData}
			case has("interfaces"):
				return Request{"digitalocean", Network}
			}
			return Request{"digitalocean", Instance}
		}
		switch at(1) {
		case "identity":
			return Request{"azure", Credentials}
		case "attested":
			return Request{"azure", Identity}
		case "instance":
			if at(2) == "network" {
				return Request{"azure", Network}
			}
			return Request{"azure", Instance}
		}
	case "openstack":
		switch at(2) {
		case "user_data", "vendor_data.json", "vendor_data2.json", "password":
			return Request{"openstack", UserData}
		case "network_data.json":
			return Request{"openstack", Network}
		}
		return Request{"openstack", Instance}
	case "opc": // Oracle
		switch {
		case at(2) == "identity":
			return Request{"oracle", Credentials}
		case at(2) == "instance" && at(3) == "metadata":
			return Request{"oracle", UserData}
		case at(2) == "vnics":
			return Request{"oracle", Network}
		}
		return Request{"oracle", Instance}
	case "v2", "v3", "v4":
		if at(1) == "credentials" { // a container's role, on ECS
			return Request{"aws", Credentials}
		}
	}
	if !version(at(0)) {
		return Request{}
	}
	switch at(1) {
	case "api":
		if at(2) == "token" && method == "PUT" {
			return Request{"aws", SessionToken}
		}
	case "user-data":
		return Request{"aws", UserData}
	case "dynamic":
		return Request{"aws", Identity}
	case "meta-data":
		switch at(2) {
		case "ram":
			return Request{"alibaba", Credentials}
		case "iam", "identity-credentials":
			if has("security-credentials") {
				return Request{"aws", Credentials}
			}
		case "network", "local-ipv4", "public-ipv4", "mac", "local-hostname", "public-hostname", "hostname":
			return Request{"aws", Network}
		}
		return Request{"aws", Instance}
	}
	return Request{}
}

// version reports whether s is one of EC2's: latest, 1.0, or a date.
func version(s string) bool {
	if s == "latest" || s == "1.0" {
		return true
	}
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return false
	}
	return strings.Trim(s, "0123456789-") == ""
}
