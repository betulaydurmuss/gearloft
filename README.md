<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="gearloft" src="docs/assets/wordmark-light.svg" width="460">
</picture>

Reads the Modbus TCP in packet captures. gearloft pairs every request
with its response, maps the coils and registers each device was asked for
and told, and flags writes the site's policy does not allow, setpoints
written outside their range, commands that restart or silence a device,
function and unit scans, write floods, coils toggled back and forth and
devices that stop answering.

[![ci](https://github.com/betulaydurmuss/gearloft/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/gearloft/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/gearloft/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/gearloft/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-4d7c0f)
[![MIT](https://img.shields.io/badge/license-MIT-4b5563)](LICENSE)

## What it does

Modbus runs pumps, valves, drives and breakers in water works, factories
and buildings. Its TCP form has no log in and no signature: any host that
reaches port 502 can read every register of a device and write any coil.
What keeps a plant safe is the network around it and knowing who talks to
what. A capture of the control network answers exactly that.

gearloft reads a pcap or pcapng capture, decodes Ethernet, Linux cooked,
loopback and raw IP frames down to TCP, puts each direction of a
connection back in order, recognises Modbus TCP by its MBAP header on any
port and reads the function codes both ways: reads and writes of coils
and registers, mask writes, read/write multiple registers, diagnostics,
device identification and exceptions. From them it builds:

- **devices**: each unit behind each server address and port, with its
  identity when a master asked for it, the masters that talked to it, the
  functions used, the exceptions it answered and the requests it never
  answered;
- **a register map** for each device: every coil and register addressed,
  how often it was read and written, its last value, the range of values
  written and who wrote it, and a timeline of every write;
- **masters** and **connections**: each host that sent requests, with its
  devices, functions and busiest second of writes, and each TCP
  connection with every request and its answer.

It checks them against a **policy** that names the local networks, the
hosts allowed to be masters, which hosts may write which coils and
holding registers of which device, the bounds of setpoints, whether
restart and listen-only commands are part of normal work, the Modbus
ports and how fast a master may write, and raises **findings**: 15
checks, from a vendor tool reading device identities to an office laptop
switching off the pumps.

gearloft only reads files. It never sends a packet and never connects to
a device. It has no dependencies beyond the Go standard library.

## Architecture

```mermaid
flowchart LR
    F[pcap / pcapng<br/>file, upload, growing file] --> R[pcap reader]
    D[demo water works] --> C
    R --> C[capture]
    C --> K[packet<br/>Ethernet, SLL, IPv4, IPv6, TCP]
    K --> B[bus<br/>reassembly, pairing, register map]
    B --> M[modbus<br/>MBAP, function codes]
    M --> B
    P[policy] --> B
    B --> O[report<br/>table, json, markdown]
    B --> W[panel<br/>API + SSE]
```

How the streams are put back together, how requests and responses are
paired, how each check decides, the limits and the policy format are
described in [docs/architecture.md](docs/architecture.md).

## Screenshots

The overview: the verdict, the counts and who talks to whom. Masters sit
on the left and servers on the right; a thicker line carries more
requests, a lime one carries writes and a red one comes from a master with
a serious finding. Below, requests, writes and refusals over the capture.

![Overview](docs/screenshots/overview.png)

One device: its register map, one square for each coil or register, grey
for reads and lime for writes, with a red edge on a point written against
the policy. Below, the writes along the capture, one lane for each
master, and every write with what was wrong with it.

![Device](docs/screenshots/device-pumps.png)

| | |
|---|---|
| ![Devices](docs/screenshots/devices.png) | ![Filter PLC](docs/screenshots/device-filters.png) |
| ![Masters](docs/screenshots/masters.png) | ![Master](docs/screenshots/master.png) |
| ![Connections](docs/screenshots/connections.png) | ![Connection](docs/screenshots/connection.png) |
| ![Findings](docs/screenshots/findings.png) | ![Policy](docs/screenshots/policy.png) |

## Install

```sh
go install github.com/betulaydurmuss/gearloft/cmd/gearloft@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/gearloft/releases).

## Capturing

Capture whole frames on a mirror port or tap of the control network:

```sh
tcpdump -i eth1 -s 0 -w plant.pcap 'tcp port 502'
```

To find Modbus on ports nobody expected, capture all TCP instead;
gearloft recognises a connection by its first request, on any port, and
flags ports the policy does not list.

## Usage

```sh
# Audit a capture against the policy of the site
gearloft audit -policy site.policy plant.pcap

# Only the serious findings, as Markdown for a ticket
gearloft audit -policy site.policy -level bad -format markdown plant.pcap > audit.md

# Fail a CI step or a cron job when anything serious turns up
gearloft audit -policy site.policy -fail-on bad plant.pcap

# Devices, and one with its register map and writes
gearloft devices plant.pcap
gearloft device -key 192.0.2.10:502/1 plant.pcap

# Masters and connections, and one of each
gearloft masters -format json plant.pcap
gearloft master -addr 192.0.2.5 plant.pcap
gearloft connections plant.pcap
gearloft connection -id c1 plant.pcap

# Draft a policy from a capture of a healthy plant, check it
gearloft learn -o site.policy plant.pcap
gearloft policy -check site.policy

# Every finding gearloft can raise
gearloft checks

# The panel, on files, on a file tcpdump is still writing, or on the demo
gearloft serve -policy site.policy plant.pcap other.pcapng
gearloft serve -follow -policy site.policy /tmp/plant.pcap
gearloft serve -demo                      # http://127.0.0.1:8769/

# Write the demo capture and its policy to look at in other tools
gearloft demo -o demo.pcap -policy-out demo.policy
```

Flags come before file names.

```
$ gearloft audit -policy demo.policy -limit 6 demo.pcap
demo.pcap  ethernet  2519 frames over 9m59s, policy demo.policy: unsafe: the process can be changed by the wrong hands
1230 requests from 9 masters to 20 devices on 4 servers in 36 connections; 62 writes, 1168 reads, 52 refused, 46 unanswered; 1 unreadable
network 192.0.2.0/24
findings: 5 bad, 15 warn, 2 info

LEVEL  FINDING                SUBJECT                  SEEN  LAST      DETAIL
bad    unauthorized-write     master 192.0.2.31        2     09:05:45  made 2 writes to 192.0.2.10:502/1 against the writer rules for 192.0.2.10/1 holding registers 100-199
bad    unauthorized-write     master 192.0.2.40        5     09:09:00  made 5 writes to 192.0.2.10:502/1, 192.0.2.12:502/0 against the writer rules for 192.0.2.10/1 coils 0-15, 192.0.2.12 holding registers *
bad    unauthorized-write     master 192.0.2.41        38    09:07:50  made 38 writes to 192.0.2.11:502/1 against the writer rules for 192.0.2.11/1 coils 0-31, 192.0.2.11/1 holding registers 200-299
bad    setpoint-out-of-range  device 192.0.2.10:502/1  1     09:05:31  holding register 100 was written 2600, outside 0 to 1800 (pump 1 speed rpm), by 192.0.2.31
bad    diagnostic-control     device 192.0.2.11:502/1  2     09:07:20  was sent 2 diagnostics requests (force listen only mode, restart communications) by 192.0.2.41
warn   unknown-master         master 192.0.2.31        2     09:05:45  is not among the policy's masters and sent 2 requests to 192.0.2.10:502/1
```

```
$ gearloft devices -policy demo.policy demo.pcap
DEVICE             IDENTITY                        MASTERS                      REQUESTS  READS  WRITES  EXCEPTIONS  UNANSWERED  POINTS                                             WORST
192.0.2.10:502/1   Example Controls EC-410 v4.2.1  192.0.2.5, 192.0.2.7 +5      400       390    10      7           1           8 coils, 18 holding registers, 16 input registers  bad
192.0.2.12:502/2   -                               192.0.2.5, 203.0.113.66      126       121    5       18          0           1 coils, 4 holding registers                       warn
192.0.2.12:502/3   -                               192.0.2.5, 203.0.113.66      121       121    0       0           44          4 holding registers                                warn
...
```

### Policy

```
# The water works: two PLCs and a gateway to three remote units.
network 192.0.2.0/24

# The SCADA server, the engineering station and the historian.
master 192.0.2.5 192.0.2.6 192.0.2.7

# Only SCADA runs the pumps; setpoints are SCADA's and engineering's.
writer 192.0.2.10/1 coils 0-15 192.0.2.5
writer 192.0.2.10/1 holding 100-199 192.0.2.5 192.0.2.6
writer 192.0.2.12 holding * 192.0.2.5

range 192.0.2.10/1 100 0 1800 pump 1 speed rpm

diagnostics deny
max-rate 20
```

| Statement | Meaning | Default |
|---|---|---|
| `network PREFIX...` | the local networks | taken from the masters and devices |
| `master PREFIX...` | the hosts allowed to send requests; any other is `unknown-master` | any host inside the policy's networks, or any host when it names none |
| `writer DEVICE TABLE SPAN PREFIX...` | only these hosts may write the coils or holding registers in the span; anyone else is `unauthorized-write`. Points no writer line covers are open | none (the check is off) |
| `range DEVICE ADDRESS MIN MAX [LABEL]` | the values a holding register may be written; any other is `setpoint-out-of-range` | none |
| `diagnostics allow\|deny` | whether restart and listen-only commands are normal work | deny |
| `modbus-ports PORT...` | the ports Modbus is expected on; any other is `odd-port` | 502 |
| `max-rate N` | the most writes a second from one master before `write-flood` | 20 |

A device is `ADDR`, `ADDR:PORT`, `ADDR/UNIT`, `ADDR:PORT/UNIT` or `*`; a
table is `coils` or `holding`; a span is `N`, `N-M` or `*`.

`gearloft learn` writes a draft from a capture: the local network, every
master, one writer line for each run of points the same masters wrote,
the Modbus ports seen and a write rate with room to spare. Masters with a
serious finding, a scan or unreadable traffic are left out and listed on
standard error. Ranges are left for you: a capture shows the values that
were written, not the ones that are safe.

### Findings

| Level | Code | Raised when |
|---|---|---|
| bad | `unauthorized-write` | a master writes points a writer line keeps for other hosts |
| bad | `setpoint-out-of-range` | a holding register is written outside its range |
| bad | `diagnostic-control` | a device is told to restart its communications or to listen only |
| warn | `unknown-master` | a host the policy does not list sends requests |
| warn | `function-scan`, `unit-scan`, `address-sweep` | 'illegal function' for three or more function codes, eight or more unit identifiers on one server, or ten 'illegal data address' answers from one device |
| warn | `exception-rate`, `no-response` | a device refuses a tenth or more of its requests, or leaves three or more unanswered |
| warn | `write-flood`, `rapid-toggle` | more writes a second than allowed, or a coil changed six times within ten seconds |
| warn | `broadcast-write` | a write to unit 0, which a gateway passes to every device behind it |
| warn | `malformed` | a stream that started as Modbus TCP and then could not be read |
| info | `device-identification`, `odd-port` | a master read device identities, or Modbus ran on a port the policy does not list |

`gearloft checks` lists them with what each means and what to do.

### Formats and links

Classic pcap (microsecond and nanosecond, both byte orders) and pcapng with
several interfaces and timestamp resolutions. Ethernet with VLAN tags,
Linux cooked (v1 and v2), BSD loopback and raw IPv4 and IPv6. IPv6
extension headers are walked; fragments are counted and skipped.

### Container

```sh
docker build -t gearloft .
docker run --rm -p 127.0.0.1:8769:8769 -e GEARLOFT_TOKEN=change-me gearloft
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the captures in a folder instead, read-only, against the policy
beside them, with uploads off.

## Limits

gearloft sees what the capture saw. A connection already open when the capture
began is followed from its first whole message, and the side that spoke
first is taken for the master; values are only known for points that
were read or written.
Modbus RTU over serial lines, Modbus over UDP and Modbus inside TLS are
not read. Behind a gateway, the unit identifier is the only way to tell
devices apart. Without a policy, anyone may write anything and the
networks are guessed from the hosts.

## Security note

gearloft reads untrusted files: every length is checked before use, a
message is at most 260 bytes, a direction keeps at most 64 segments
waiting for a gap, and connections, devices, points, findings and the
requests kept per connection are all bounded, so a flood or a fuzzer
cannot exhaust memory. Identification strings come from the network and
are always shown as text. The panel listens on loopback by default; any
other address needs `-listen-any` and a token. Uploads are size-limited
and can be turned off with `-max-upload 0`. The demo uses only
documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
See [SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
