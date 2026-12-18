# Security

## Reporting a problem

Please report a vulnerability privately through GitHub
[security advisories](https://github.com/betulaydurmuss/gearloft/security/advisories/new)
rather than in an issue. Say what you ran, on which capture if you can share
one, and what happened. You will get an answer within a week.

## What gearloft touches

- gearloft reads capture files, standard input or a file that is still
  growing. It never opens a raw socket, never connects to a device and
  never sends a packet. It writes nothing except the files `gearloft demo`
  and `gearloft learn -o` are asked to create.
- The panel listens on 127.0.0.1:8769 by default. Any other address needs
  `-listen-any` and a token (`-token` or `GEARLOFT_TOKEN`); the token is
  compared in constant time and every API answer is marked `no-store`.
- The page is served with a strict Content Security Policy: no inline
  script, no inline style, no outside origin.
- Uploads are limited in size (`-max-upload`, 0 turns them off) and are
  read in memory, never written to disk.

## Untrusted input

- Every length in a capture, a TCP segment and a Modbus message is checked
  before it is used. A Modbus TCP message is at most 260 bytes; a header
  with another protocol identifier or length ends the stream as
  `malformed`.
- A direction of a connection keeps at most 64 segments waiting for a gap;
  past that the rest of the stream is dropped.
- Connections, devices, points, findings, seconds of rates and requests
  kept per connection are all bounded (65 536 connections, 4 096 devices,
  200 000 points, 2 048 findings, 400 requests a connection, 200 writes a
  device), and what is dropped is counted.
- Device identification strings come from the network and are always
  shown as text, in the terminal, in Markdown and in the panel.

## What a capture holds

A capture of a control network shows every device, the values it reports
and every command sent to it. gearloft keeps everything in its own process
and sends it nowhere. Treat the captures, the reports and the panel as
you would treat the plant's drawings.
