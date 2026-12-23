package dockerpot

import (
	"encoding/json"
	"time"
)

// These are the API's types at Docker Engine 24.0.7 (API 1.43), with its
// field order and names: clients show it, and scanners compare it. The
// definitions are the engine's published ones (Apache-2.0).

// strSlice is a list a client may also send as one string.
type strSlice []string

func (s *strSlice) UnmarshalJSON(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	p := []string{}
	if err := json.Unmarshal(b, &p); err != nil {
		var one string
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		p = append(p, one)
	}
	*s = p
	return nil
}

type healthConfig struct {
	Test        []string `json:",omitempty"`
	Interval    int64    `json:",omitempty"`
	Timeout     int64    `json:",omitempty"`
	StartPeriod int64    `json:",omitempty"`
	Retries     int      `json:",omitempty"`
}

type config struct {
	Hostname        string
	Domainname      string
	User            string
	AttachStdin     bool
	AttachStdout    bool
	AttachStderr    bool
	ExposedPorts    map[string]struct{} `json:",omitempty"`
	Tty             bool
	OpenStdin       bool
	StdinOnce       bool
	Env             []string
	Cmd             strSlice
	Healthcheck     *healthConfig `json:",omitempty"`
	ArgsEscaped     bool          `json:",omitempty"`
	Image           string
	Volumes         map[string]struct{}
	WorkingDir      string
	Entrypoint      strSlice
	NetworkDisabled bool   `json:",omitempty"`
	MacAddress      string `json:",omitempty"`
	OnBuild         []string
	Labels          map[string]string
	StopSignal      string   `json:",omitempty"`
	StopTimeout     *int     `json:",omitempty"`
	Shell           strSlice `json:",omitempty"`
}

type (
	logConfig struct {
		Type   string
		Config map[string]string
	}
	portBinding struct {
		HostIP   string `json:"HostIp"`
		HostPort string
	}
	restartPolicy struct {
		Name              string
		MaximumRetryCount int
	}
	deviceMapping struct{ PathOnHost, PathInContainer, CgroupPermissions string }
	deviceRequest struct {
		Driver       string
		Count        int
		DeviceIDs    []string
		Capabilities [][]string
		Options      map[string]string
	}
	ulimit struct {
		Name string
		Hard int64
		Soft int64
	}
	bindOptions struct {
		Propagation      string `json:",omitempty"`
		NonRecursive     bool   `json:",omitempty"`
		CreateMountpoint bool   `json:",omitempty"`
	}
	mount struct {
		Type          string           `json:",omitempty"`
		Source        string           `json:",omitempty"`
		Target        string           `json:",omitempty"`
		ReadOnly      bool             `json:",omitempty"`
		Consistency   string           `json:",omitempty"`
		BindOptions   *bindOptions     `json:",omitempty"`
		VolumeOptions *json.RawMessage `json:",omitempty"`
		TmpfsOptions  *json.RawMessage `json:",omitempty"`
	}
)

type resources struct {
	CPUShares            int64 `json:"CpuShares"`
	Memory               int64
	NanoCPUs             int64 `json:"NanoCpus"`
	CgroupParent         string
	BlkioWeight          uint16
	BlkioWeightDevice    []json.RawMessage
	BlkioDeviceReadBps   []json.RawMessage
	BlkioDeviceWriteBps  []json.RawMessage
	BlkioDeviceReadIOps  []json.RawMessage
	BlkioDeviceWriteIOps []json.RawMessage
	CPUPeriod            int64 `json:"CpuPeriod"`
	CPUQuota             int64 `json:"CpuQuota"`
	CPURealtimePeriod    int64 `json:"CpuRealtimePeriod"`
	CPURealtimeRuntime   int64 `json:"CpuRealtimeRuntime"`
	CpusetCpus           string
	CpusetMems           string
	Devices              []deviceMapping
	DeviceCgroupRules    []string
	DeviceRequests       []deviceRequest
	KernelMemory         int64 `json:",omitempty"`
	KernelMemoryTCP      int64 `json:",omitempty"`
	MemoryReservation    int64
	MemorySwap           int64
	MemorySwappiness     *int64
	OomKillDisable       *bool
	PidsLimit            *int64
	Ulimits              []*ulimit
	CPUCount             int64 `json:"CpuCount"`
	CPUPercent           int64 `json:"CpuPercent"`
	IOMaximumIOps        uint64
	IOMaximumBandwidth   uint64
}

type hostConfig struct {
	Binds           []string
	ContainerIDFile string
	LogConfig       logConfig
	NetworkMode     string
	PortBindings    map[string][]portBinding
	RestartPolicy   restartPolicy
	AutoRemove      bool
	VolumeDriver    string
	VolumesFrom     []string
	ConsoleSize     [2]uint
	Annotations     map[string]string `json:",omitempty"`
	CapAdd          strSlice
	CapDrop         strSlice
	CgroupnsMode    string
	DNS             []string `json:"Dns"`
	DNSOptions      []string `json:"DnsOptions"`
	DNSSearch       []string `json:"DnsSearch"`
	ExtraHosts      []string
	GroupAdd        []string
	IpcMode         string
	Cgroup          string
	Links           []string
	OomScoreAdj     int
	PidMode         string
	Privileged      bool
	PublishAllPorts bool
	ReadonlyRootfs  bool
	SecurityOpt     []string
	StorageOpt      map[string]string `json:",omitempty"`
	Tmpfs           map[string]string `json:",omitempty"`
	UTSMode         string
	UsernsMode      string
	ShmSize         int64
	Sysctls         map[string]string `json:",omitempty"`
	Runtime         string            `json:",omitempty"`
	Isolation       string
	resources
	Mounts        []mount `json:",omitempty"`
	MaskedPaths   []string
	ReadonlyPaths []string
	Init          *bool `json:",omitempty"`
}

type (
	endpointIPAM struct {
		IPv4Address  string   `json:",omitempty"`
		IPv6Address  string   `json:",omitempty"`
		LinkLocalIPs []string `json:",omitempty"`
	}
	endpoint struct {
		IPAMConfig          *endpointIPAM
		Links               []string
		Aliases             []string
		NetworkID           string
		EndpointID          string
		Gateway             string
		IPAddress           string
		IPPrefixLen         int
		IPv6Gateway         string
		GlobalIPv6Address   string
		GlobalIPv6PrefixLen int
		MacAddress          string
		DriverOpts          map[string]string
	}
	networkingConfig struct {
		EndpointsConfig map[string]*endpoint
	}
)

// createBody is what POST /containers/create takes.
type createBody struct {
	*config
	HostConfig       *hostConfig
	NetworkingConfig *networkingConfig
}

type mountPoint struct {
	Type        string `json:",omitempty"`
	Name        string `json:",omitempty"`
	Source      string
	Destination string
	Driver      string `json:",omitempty"`
	Mode        string
	RW          bool
	Propagation string
}

type port struct {
	IP          string `json:"IP,omitempty"`
	PrivatePort uint16 `json:"PrivatePort"`
	PublicPort  uint16 `json:"PublicPort,omitempty"`
	Type        string `json:"Type"`
}

type networksOnly struct{ Networks map[string]*endpoint }

// listed is a container in GET /containers/json.
type listed struct {
	ID         string `json:"Id"`
	Names      []string
	Image      string
	ImageID    string
	Command    string
	Created    int64
	Ports      []port
	SizeRw     int64 `json:",omitempty"`
	SizeRootFs int64 `json:",omitempty"`
	Labels     map[string]string
	State      string
	Status     string
	HostConfig struct {
		NetworkMode string `json:",omitempty"`
	}
	NetworkSettings networksOnly
	Mounts          []mountPoint
}

type containerState struct {
	Status     string
	Running    bool
	Paused     bool
	Restarting bool
	OOMKilled  bool
	Dead       bool
	Pid        int
	ExitCode   int
	Error      string
	StartedAt  string
	FinishedAt string
}

type graphDriver struct {
	Data map[string]string
	Name string
}

type networkSettings struct {
	Bridge                 string
	SandboxID              string
	HairpinMode            bool
	LinkLocalIPv6Address   string
	LinkLocalIPv6PrefixLen int
	Ports                  map[string][]portBinding
	SandboxKey             string
	SecondaryIPAddresses   []string
	SecondaryIPv6Addresses []string
	EndpointID             string
	Gateway                string
	GlobalIPv6Address      string
	GlobalIPv6PrefixLen    int
	IPAddress              string
	IPPrefixLen            int
	IPv6Gateway            string
	MacAddress             string
	Networks               map[string]*endpoint
}

// inspected is GET /containers/{id}/json.
type inspected struct {
	ID              string `json:"Id"`
	Created         string
	Path            string
	Args            []string
	State           containerState
	Image           string
	ResolvConfPath  string
	HostnamePath    string
	HostsPath       string
	LogPath         string
	Name            string
	RestartCount    int
	Driver          string
	Platform        string
	MountLabel      string
	ProcessLabel    string
	AppArmorProfile string
	ExecIDs         []string
	HostConfig      *hostConfig
	GraphDriver     graphDriver
	SizeRw          *int64 `json:",omitempty"`
	SizeRootFs      *int64 `json:",omitempty"`
	Mounts          []mountPoint
	Config          *config
	NetworkSettings networkSettings
}

type imageSummary struct {
	Containers  int64
	Created     int64
	ID          string `json:"Id"`
	Labels      map[string]string
	ParentID    string `json:"ParentId"`
	RepoDigests []string
	RepoTags    []string
	SharedSize  int64
	Size        int64
	VirtualSize int64 `json:"VirtualSize,omitempty"`
}

type imageInspect struct {
	ID              string `json:"Id"`
	RepoTags        []string
	RepoDigests     []string
	Parent          string
	Comment         string
	Created         string
	Container       string
	ContainerConfig *config
	DockerVersion   string
	Author          string
	Config          *config
	Architecture    string
	Os              string
	Size            int64
	VirtualSize     int64 `json:"VirtualSize,omitempty"`
	GraphDriver     graphDriver
	RootFS          struct {
		Type   string   `json:",omitempty"`
		Layers []string `json:",omitempty"`
	}
	Metadata struct {
		LastTagTime time.Time
	}
}

type historyItem struct {
	Comment   string
	Created   int64
	CreatedBy string
	ID        string `json:"Id"`
	Size      int64
	Tags      []string
}

type imageDeleted struct {
	Deleted  string `json:"Deleted,omitempty"`
	Untagged string `json:"Untagged,omitempty"`
}

type (
	ipamConfig struct {
		Subnet     string            `json:",omitempty"`
		IPRange    string            `json:",omitempty"`
		Gateway    string            `json:",omitempty"`
		AuxAddress map[string]string `json:"AuxiliaryAddresses,omitempty"`
	}
	ipam struct {
		Driver  string
		Options map[string]string
		Config  []ipamConfig
	}
	endpointResource struct {
		Name        string
		EndpointID  string
		MacAddress  string
		IPv4Address string
		IPv6Address string
	}
	network struct {
		bytes      int64 // of the request that made it
		Name       string
		ID         string `json:"Id"`
		Created    time.Time
		Scope      string
		Driver     string
		EnableIPv6 bool
		IPAM       ipam
		Internal   bool
		Attachable bool
		Ingress    bool
		ConfigFrom struct{ Network string }
		ConfigOnly bool
		Containers map[string]endpointResource
		Options    map[string]string
		Labels     map[string]string
	}
	networkCreate struct {
		CheckDuplicate bool
		Driver         string
		EnableIPv6     bool
		IPAM           *ipam
		Internal       bool
		Attachable     bool
		Ingress        bool
		Options        map[string]string
		Labels         map[string]string
		Name           string
	}
	volume struct {
		bytes      int64  // of the request that made it
		CreatedAt  string `json:"CreatedAt,omitempty"`
		Driver     string
		Labels     map[string]string
		Mountpoint string
		Name       string
		Options    map[string]string
		Scope      string
	}
)

type execConfig struct {
	User         string
	Privileged   bool
	Tty          bool
	ConsoleSize  *[2]uint `json:",omitempty"`
	AttachStdin  bool
	AttachStderr bool
	AttachStdout bool
	Detach       bool
	DetachKeys   string
	Env          []string
	WorkingDir   string
	Cmd          []string
}

type registryAuth struct {
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	Auth          string `json:"auth,omitempty"`
	Email         string `json:"email,omitempty"`
	ServerAddress string `json:"serveraddress,omitempty"`
	IdentityToken string `json:"identitytoken,omitempty"`
	RegistryToken string `json:"registrytoken,omitempty"`
}
