# How gearloft works

## Packages

| Package | Does |
|---|---|
| `internal/pcap` | reads classic pcap and pcapng, writes classic pcap |
| `internal/packet` | decodes Ethernet (with VLAN tags), Linux cooked v1 and v2, BSD loopback and raw IP down to a TCP segment |
| `internal/modbus` | reads and writes Modbus TCP messages: the MBAP header and the function codes, requests and responses |
| `internal/policy` | reads and writes the policy file |
| `internal/bus` | puts the streams back together, pairs requests with responses, keeps the register map and raises findings |
| `internal/capture` | feeds frames to the analysis under a lock and keeps a cached view; a set of captures tells listeners when one changes |
| `internal/report` | writes the analysis as a table, JSON or Markdown |
| `internal/server` | the JSON API, the event stream and the embedded panel |
| `internal/demo` | a made-up water works that raises every check |
| `cmd/gearloft` | the command line |

## From frames to messages

Each TCP connection is keyed by its two ends. A SYN without ACK marks the
side that opened it; a SYN on a four-tuple that already carried data
starts a new connection and ends the old one. Each direction keeps the
next sequence number it expects. A segment that starts later waits, up to
64 of them; a segment that overlaps what was read is trimmed; a gap that
never closes drops the rest of that direction.

A connection carries Modbus when the side that opened it starts with a
message that looks like a Modbus TCP request: protocol identifier zero, a
length from 2 to 254 and a public function code. Anything else is left
alone after its first bytes. Once a connection is Modbus, each direction
is cut into messages by the length in the header. A message that cannot
be read ends that direction and counts as `malformed` against the host
that sent it.

## Requests and responses

The MBAP header carries a transaction identifier, the protocol identifier,
a length and the unit identifier. gearloft keeps the requests still
waiting on each connection by transaction identifier. A response with the
same identifier and unit answers it; one with an unknown identifier is
counted as an answer nobody asked for. A request whose identifier is used
again before an answer, one still waiting when its connection ended, and
one still waiting two seconds after the end of the capture count as
unanswered. A write to unit 0 is a broadcast and is never answered.

A response with the high bit of its function code set is an exception;
its code is kept for the device, and 'illegal function', 'illegal data
address' and the rest are counted for the master that got them.

## The register map

A device is one unit identifier behind one server address and port. For
each request gearloft notes the table it addresses (coils, discrete
inputs, holding registers or input registers) and each point in the
range. A read counts against each point, and the response fills in their
values. A write counts against each point, keeps the value written, the
smallest and largest value written, the masters that wrote it and the
times its value changed, and adds a line to the device's write timeline.
Function 23 is both: its read half is read, its write half written.

## Checks

| Code | How it decides |
|---|---|
| `unauthorized-write` | for each write, the writer lines whose device, table and span cover any point written; when one covers it and none lists the master, the write is counted against the master |
| `setpoint-out-of-range` | each value written to a holding register with a range line, against its bounds; one finding a register |
| `diagnostic-control` | a function 8 request with sub-function 1 (restart communications) or 4 (force listen only), unless the policy allows diagnostics |
| `unknown-master` | a master outside the policy's master prefixes, or outside its networks when it lists no masters |
| `function-scan` | one master told 'illegal function' for three or more different function codes |
| `unit-scan` | one master addressing eight or more unit identifiers on one server |
| `address-sweep` | one master told 'illegal data address' ten or more times by one device |
| `exception-rate` | a device that answered at least 20 requests with a tenth or more of them exceptions |
| `no-response` | a device with three or more unanswered requests |
| `write-flood` | a master writing more times in one second than `max-rate` |
| `rapid-toggle` | a coil whose value changed six or more times within ten seconds |
| `broadcast-write` | a write to unit 0 |
| `malformed` | an unreadable stream, by the host that sent it |
| `device-identification` | a function 43/14 request |
| `odd-port` | Modbus on a server port the policy does not list |

Findings are sorted by level, then by the order of the catalog, so the
report reads the same way every time.

## Limits

| Limit | Default |
|---|---|
| connections | 65 536 |
| devices | 4 096 |
| points | 200 000 |
| findings | 2 048 |
| requests kept a connection | 400 |
| writes kept a device | 200 |
| value changes kept a point | 32 |
| seconds of rates | 4 hours |
| segments waiting for a gap | 64 |
| request timeout | 2 seconds |

What is dropped is counted and shown in the summary.

## The panel

`gearloft serve` reads its files in the background and serves the panel
as soon as it starts. The page asks `/api/captures/{id}` for the view of a
capture, and the detail endpoints for one device (`/device?key=`), master
(`/masters/{addr}`) or connection (`/connections/{id}`). `/api/stream`
sends an event whenever a capture changes, at most every half second, and
the page redraws at most every two seconds. With `-follow` a file that
tcpdump is still writing is read as it grows.

The page is plain JavaScript modules with no build step. It sets text as
text, draws its charts as SVG with classes, and is served under a Content
Security Policy that allows no inline script or style.

## Policy grammar

```
network PREFIX...
master PREFIX...
writer DEVICE TABLE SPAN PREFIX...
range DEVICE ADDRESS MIN MAX [LABEL]
diagnostics allow|deny
modbus-ports PORT...
max-rate N
```

`DEVICE` is `*`, `ADDR`, `ADDR:PORT`, `ADDR/UNIT` or `ADDR:PORT/UNIT`,
with IPv6 and a port in brackets. `TABLE` is `coils` or `holding`. `SPAN`
is `*`, `N` or `N-M`. A prefix may be a bare address. `#` starts a
comment at the start of a line or after a space. `gearloft policy -check`
reads a file and prints it back as gearloft understood it.
