package cloudmeta

import "testing"

func TestParseLine(t *testing.T) {
	for line, want := range map[string]Request{
		"PUT /latest/api/token":                                                            {"aws", SessionToken},
		"GET /latest/api/token":                                                            {},
		"GET /latest/meta-data/":                                                           {"aws", Instance},
		"GET //latest//meta-data/iam/info":                                                 {"aws", Instance},
		"GET /latest/meta-data/instance-id?x=1":                                            {"aws", Instance},
		"GET /2021-07-15/meta-data/mac":                                                    {"aws", Network},
		"GET /1.0/meta-data/network/interfaces/macs/":                                      {"aws", Network},
		"GET /latest/meta-data/iam/security-credentials/":                                  {"aws", Credentials},
		"GET /latest/meta-data/iam/security-credentials/a-role":                            {"aws", Credentials},
		"GET /latest/meta%2ddata/iam/security-credentials/a-role":                          {"aws", Credentials},
		"GET http://169.254.169.254/latest/meta-data/iam/security-credentials/ HTTP/1.1":   {"aws", Credentials},
		"GET /latest/meta-data/identity-credentials/ec2/security-credentials/ec2-instance": {"aws", Credentials},
		"GET /latest/user-data":                                                            {"aws", UserData},
		"GET /latest/dynamic/instance-identity/document":                                   {"aws", Identity},
		"GET /v2/credentials/0a1b":                                                         {"aws", Credentials},
		"GET /latest/meta-data/ram/security-credentials/":                                  {"alibaba", Credentials},
		"GET /computeMetadata/v1/":                                                         {"gcp", Instance},
		"GET /computeMetadata/v1/instance/service-accounts/default/token":                  {"gcp", Credentials},
		"GET /computeMetadata/v1/instance/attributes/kube-env":                             {"gcp", UserData},
		"GET /computeMetadata/v1/instance/network-interfaces/":                             {"gcp", Network},
		"GET /metadata/identity/oauth2/token?api-version=2018-02-01":                       {"azure", Credentials},
		"GET /metadata/instance?api-version=2021-02-01":                                    {"azure", Instance},
		"GET /metadata/instance/network":                                                   {"azure", Network},
		"GET /metadata/attested/document":                                                  {"azure", Identity},
		"GET /metadata/v1.json":                                                            {"digitalocean", Instance},
		"GET /metadata/v1/user-data":                                                       {"digitalocean", UserData},
		"GET /metadata/v1/interfaces/public/0":                                             {"digitalocean", Network},
		"GET /openstack/latest/meta_data.json":                                             {"openstack", Instance},
		"GET /openstack/latest/user_data":                                                  {"openstack", UserData},
		"GET /openstack/latest/network_data.json":                                          {"openstack", Network},
		"GET /opc/v2/instance/":                                                            {"oracle", Instance},
		"GET /opc/v2/instance/metadata/":                                                   {"oracle", UserData},
		"GET /opc/v2/identity/cert.pem":                                                    {"oracle", Credentials},
		"GET /opc/v2/vnics/":                                                               {"oracle", Network},
		"GET /":                                                                            {}, "GET /latest": {}, "GET /metadata": {}, "GET /v2/x": {}, "GET /2021x07-15/meta-data/": {}, "GET /1234567890/meta-data/": {}, "GET /favicon.ico": {}, "GET": {}, "": {}, "GET %zz": {},
	} {
		if got := ParseLine(line); got != want {
			t.Errorf("%s: %+v, want %+v", line, got, want)
		}
	}
}

func FuzzParseLine(f *testing.F) {
	f.Add("GET /latest/meta-data/iam/security-credentials/x")
	f.Add("GET /computeMetadata/v1/../../metadata/identity")
	f.Fuzz(func(t *testing.T, line string) {
		if r := ParseLine(line); (r.Cloud == "") != (r.What == "") {
			t.Fatalf("%q: %+v", line, r)
		}
	})
}
