# Contributing

Thank you for wanting to help.

- Keep to the standard library; gearloft has no dependencies and should
  stay that way.
- Run `gofmt`, `make lint` and `make test` before sending a change.
- A new check needs an entry in `internal/bus/catalog.go`, a test that
  raises it and one that does not, and a part in the demo plant so that
  `TestEveryCheckIsFound` still holds.
- A new function code needs a request and a response in
  `internal/modbus`, built with `Marshal` and read back with `Parse`.
- Addresses in code, tests and documents come from the documentation
  ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32.
- When reporting a parsing problem, a short capture helps most. If it
  cannot be shared, the output of
  `gearloft connection -id ID -format markdown capture.pcap` for the
  connection in question often does.

Commits follow [Conventional Commits](https://www.conventionalcommits.org/).
