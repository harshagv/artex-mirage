package dockerpot

import (
	"encoding/json"
	"strings"
	"testing"
)

// What these tests want is what a Docker 24.0.7 daemon was seen to answer to
// the same requests on 2026-12-23 and 24, in docs/P12-CLOUD.md.

func TestAContainerThatCannotReachItsNetworkDoesNotStart(t *testing.T) {
	c := start(t, Config{})
	for mode, message := range map[string]string{"zz": "network zz not found", "container:nope": "No such container: nope"} {
		id := c.create("", `{"Image":"alpine","Cmd":["sleep","9"],"HostConfig":{"NetworkMode":"`+mode+`"}}`)
		var e struct{ Message string }
		c.want(404, "POST", "/containers/"+id+"/start", "").into(t, &e)
		x := c.inspect(id)
		if e.Message != message || x.State.Status != "created" || x.State.ExitCode != 128 || x.State.Error != message {
			t.Errorf("%s: %q, %+v", mode, e.Message, x.State)
		}
	}
	if d := c.sink.denied(t, "docker_start_container"); d["container"] == "" {
		t.Errorf("the attempt is not in the record: %v", d)
	}
}

func TestInspectShowsWhatStartingMakes(t *testing.T) {
	c := start(t, Config{})
	id := c.create("", `{"Image":"alpine","Cmd":["sleep","99"]}`)
	x := c.inspect(id)
	if h := x.HostConfig; x.ResolvConfPath+x.HostsPath+x.HostnamePath+x.LogPath+x.AppArmorProfile+h.Runtime+h.RestartPolicy.Name != "" || h.PortBindings != nil || h.OomKillDisable == nil {
		t.Errorf("created: %+v %+v", x, h)
	}
	c.want(204, "POST", "/containers/"+id+"/start", "")
	x = c.inspect(id)
	if h := x.HostConfig; !strings.HasSuffix(x.LogPath, id+"-json.log") || x.AppArmorProfile != "docker-default" || h.Runtime != "runc" || h.OomKillDisable != nil {
		t.Errorf("started: %+v %+v", x, h)
	}
}

func TestStatsSayNothingOfWhatDoesNotRun(t *testing.T) {
	c := start(t, Config{})
	id := c.create("ss", `{"Image":"alpine","Cmd":["sleep","99"]}`)
	type stats struct {
		Read, Preread string
		Memory        struct{ Stats map[string]int64 } `json:"memory_stats"`
		CPU           struct {
			System int64 `json:"system_cpu_usage"`
		} `json:"cpu_stats"`
		PreCPU struct {
			System int64 `json:"system_cpu_usage"`
		} `json:"precpu_stats"`
		Name, ID string
		Networks map[string]json.RawMessage
	}
	const never = "0001-01-01T00:00:00Z"
	var off, once, one stats
	c.want(200, "GET", "/containers/ss/stats?stream=0", "").into(t, &off)
	if off.Read != never || off.Preread != never || off.Memory.Stats != nil || off.CPU.System != 0 || off.Networks != nil || off.Name != "/ss" || off.ID != id {
		t.Errorf("not running: %+v", off)
	}
	c.want(204, "POST", "/containers/ss/start", "")
	c.want(200, "GET", "/containers/ss/stats?stream=0", "").into(t, &once)
	if once.Read == never || once.Preread == never || len(once.Memory.Stats) != len(memoryKeys) || once.Networks == nil {
		t.Errorf("running: %+v", once)
	}
	c.want(200, "GET", "/containers/ss/stats?stream=0&one-shot=1", "").into(t, &one)
	if one.Preread != never || one.PreCPU.System != 0 {
		t.Errorf("one shot: %+v", one)
	}
}

func TestTwoNetworksMayShareAName(t *testing.T) {
	c := start(t, Config{})
	var a, b struct{ ID, Warning string }
	c.want(201, "POST", "/networks/create", `{"Name":"two"}`).into(t, &a)
	c.want(201, "POST", "/networks/create", `{"Name":"two"}`).into(t, &b)
	if a.Warning != "" || b.Warning != "Network with name two (id : "+a.ID+") already exists" {
		t.Errorf("%+v %+v", a, b)
	}
	var e struct{ Message string }
	c.want(400, "DELETE", "/networks/two", "").into(t, &e)
	if e.Message != "network two is ambiguous (2 matches found based on name)" {
		t.Errorf("%q", e.Message)
	}
	c.want(204, "DELETE", "/networks/"+a.ID, "")
	c.want(204, "DELETE", "/networks/two", "")
}

func TestAnImageInUseKeepsItsLastTag(t *testing.T) {
	c := start(t, Config{})
	id := c.create("uu", `{"Image":"alpine","Cmd":["sleep","9"]}`)
	var e struct{ Message string }
	c.want(409, "DELETE", "/images/alpine:latest", "").into(t, &e)
	if !strings.HasPrefix(e.Message, `conflict: unable to remove repository reference "alpine:latest" (must force) - container `+id[:12]+" is using its referenced image ") {
		t.Errorf("%q", e.Message)
	}
	c.want(201, "POST", "/images/alpine:latest/tag?repo=x/y&tag=z", "")
	if r := c.want(200, "DELETE", "/images/x/y:z", ""); r.body != `[{"Untagged":"x/y:z"}]`+"\n" {
		t.Errorf("untagged: %s", r.body)
	}
}

func TestTheTypeOfAPingIsLast(t *testing.T) {
	c := start(t, Config{})
	if r := c.want(200, "GET", "/_ping", ""); r.body != "OK" || r.header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("%q %v", r.body, r.header)
	}
	if r := c.want(400, "GET", "/v1.11/info", ""); r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("%v", r.header)
	}
}
