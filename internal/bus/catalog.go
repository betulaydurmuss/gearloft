package bus

// Levels of a finding, worst first.
const (
	Bad  = "bad"
	Warn = "warn"
	Info = "info"
)

// Rank orders levels: higher is worse.
func Rank(level string) int {
	switch level {
	case Bad:
		return 3
	case Warn:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Kinds of subject a finding is about.
const (
	// KindMaster is a host that sent requests.
	KindMaster = "master"
	// KindDevice is a server address and port with a unit identifier.
	KindDevice = "device"
	// KindServer is a server address and port.
	KindServer = "server"
	// KindHost is a host that sent something unreadable.
	KindHost = "host"
)

// Check describes one kind of finding.
type Check struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Title string `json:"title"`
	// Why says what it means.
	Why string `json:"why"`
	// Fix says what to do.
	Fix string `json:"fix"`
	// Policy is set when the check needs a policy to say anything.
	Policy bool `json:"policy,omitempty"`
}

// Checks lists every check, in the order findings are reported.
var Checks = []Check{
	{"unauthorized-write", Bad, "Write by a master the policy does not allow",
		"A host wrote coils or holding registers that the policy keeps for other hosts. Writes move valves, start pumps and change setpoints: an engineering laptop, a compromised workstation or an attacker writing them is how process incidents start.",
		"Find out who sat at that address and why it wrote. Block Modbus from it at the firewall in front of the devices, or add it to the writer line if it belongs there.", true},
	{"setpoint-out-of-range", Bad, "Value written outside its allowed range",
		"A register the policy keeps within bounds was written with a value outside them. A speed, temperature or dosing setpoint outside its range can damage equipment or the process even when the master is a known one.",
		"Check the value with the operators, restore a safe one, and find out what wrote it. If the range was wrong, fix the range line.", true},
	{"diagnostic-control", Bad, "Device told to restart or go silent",
		"A diagnostics request asked a device to restart its communications or to enter listen-only mode, in which it stops answering. Both take the device off the network for a while and are used to blind operators.",
		"Find who sent it and whether maintenance was planned. Devices that support it should refuse diagnostics from anything but the engineering station.", false},
	{"unknown-master", Warn, "Master the policy does not list",
		"A host acted as a Modbus master but is not among the policy's masters, or comes from outside its networks. Modbus has no authentication: any host that can reach port 502 can read and write.",
		"Find the host. If it is a new HMI or historian, add it to the master line; if not, block it.", true},
	{"function-scan", Warn, "Master tried many function codes",
		"One master got 'illegal function' back for several different function codes. Tools that map what a device supports do exactly this.",
		"Find the host and the tool. Legitimate masters use the few functions they were configured with.", false},
	{"unit-scan", Warn, "Master walked through unit identifiers",
		"One master addressed many different unit identifiers on one server. Behind a gateway each unit is a different device; walking through them finds them all.",
		"Find the host. A master is configured with the units it polls; a walk through all of them is reconnaissance.", false},
	{"address-sweep", Warn, "Master read across addresses that do not exist",
		"One master got 'illegal data address' back many times from one device: it is probing for which coils and registers exist.",
		"Find the host and what it was looking for. Configured masters read addresses that exist.", false},
	{"exception-rate", Warn, "Many requests refused",
		"A device answered a large share of requests with exceptions. A master with the wrong map, a device that is failing or someone probing it all look like this.",
		"Read which exceptions came back and to whom, and fix the map or the device.", false},
	{"no-response", Warn, "Requests never answered",
		"Requests to a device got no answer. A device that is down, overloaded or behind a gateway that lost it leaves the process unwatched.",
		"Check the device and the gateway, and the network between them.", false},
	{"write-flood", Warn, "More writes a second than allowed",
		"One master wrote faster than the policy's max-rate. A runaway loop, a misconfigured HMI or an attack that keeps forcing values all write too often, and slow devices fall behind.",
		"Find the master and slow it down, or raise max-rate if the rate is expected.", false},
	{"rapid-toggle", Warn, "Coil switched on and off quickly",
		"A coil changed value many times within seconds. Cycling a motor, valve or breaker that fast wears it out and is a known way to damage equipment.",
		"Find what wrote it and stop it. Interlocks in the controller should refuse such a pattern.", false},
	{"broadcast-write", Warn, "Write to every unit at once",
		"A write went to unit 0, which a serial gateway passes on to every device behind it without an answer from any.",
		"Find out why. Broadcast writes are rare in normal operation and hard to undo.", false},
	{"malformed", Warn, "Unreadable Modbus",
		"A stream started as Modbus TCP and then could not be read: a header with a wrong protocol identifier or length, or a function body that does not add up.",
		"Look at the stream in a packet viewer. Broken implementations and fuzzers both send these.", false},
	{"device-identification", Info, "Device asked for its identity",
		"A master read the device identification objects: vendor, product code and revision. Inventory tools do this, and so does an attacker matching devices to known flaws.",
		"Fine from an inventory tool; worth a look from anything else.", false},
	{"odd-port", Info, "Modbus on an unexpected port",
		"Modbus TCP ran on a port other than the policy's Modbus ports (502 by default). Gateways and tunnels do this, and so do services nobody knew about.",
		"Find out what runs there and add the port to modbus-ports if it belongs.", false},
}

// CheckFor returns the check with a code.
func CheckFor(code string) Check {
	for _, c := range Checks {
		if c.Code == code {
			return c
		}
	}
	return Check{Code: code, Level: Warn, Title: code}
}
