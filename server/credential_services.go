package server

// credentialService describes a network service the credential flow can spray
// with hydra. Scheme is hydra's module name (the URL scheme hydra expects).
// NeedsLogin is false for services that authenticate with a password only, so
// the spray omits the username list for them (redis AUTH takes no username).
//
// Every scheme here is a module the image's hydra ships natively (verified on
// the forge:local image): ssh, rdp, postgres, mysql, mongodb, redis, ftp,
// telnet. Adding a service here is all that is needed to make the deterministic
// credential flow spray it; no new tool or shell string is introduced.
type credentialService struct {
	Name       string
	Port       int
	Scheme     string
	NeedsLogin bool
}

// credentialServices lists the sprayable services in priority order. When a
// host exposes more than one, the flow sprays the highest-priority one: an
// interactive shell (ssh/rdp) outranks a database, which outranks the legacy
// cleartext services. The order is the policy; credentialServiceForPorts walks
// it top to bottom.
var credentialServices = []credentialService{
	{Name: "ssh", Port: 22, Scheme: "ssh", NeedsLogin: true},
	{Name: "rdp", Port: 3389, Scheme: "rdp", NeedsLogin: true},
	{Name: "postgres", Port: 5432, Scheme: "postgres", NeedsLogin: true},
	{Name: "mysql", Port: 3306, Scheme: "mysql", NeedsLogin: true},
	{Name: "mongodb", Port: 27017, Scheme: "mongodb", NeedsLogin: true},
	{Name: "redis", Port: 6379, Scheme: "redis", NeedsLogin: false},
	{Name: "ftp", Port: 21, Scheme: "ftp", NeedsLogin: true},
	{Name: "telnet", Port: 23, Scheme: "telnet", NeedsLogin: true},
}

// credentialServicePorts is the set of ports that select the credential
// foothold flow, derived from credentialServices so the flow router and the
// spray never drift apart.
func credentialServicePorts() []int {
	ports := make([]int, 0, len(credentialServices))
	for _, svc := range credentialServices {
		ports = append(ports, svc.Port)
	}
	return ports
}

// credentialServiceForPorts picks the highest-priority sprayable service among
// the open ports, following credentialServices order. It returns false when no
// open port maps to a known service.
func credentialServiceForPorts(ports []int) (credentialService, bool) {
	open := make(map[int]bool, len(ports))
	for _, p := range ports {
		open[p] = true
	}
	for _, svc := range credentialServices {
		if open[svc.Port] {
			return svc, true
		}
	}
	return credentialService{}, false
}
