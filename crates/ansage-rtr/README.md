# ansage-rtr

The router side of the RPKI to Router protocol, from the
[ansage](https://github.com/miggish/ansage) BGP router: it receives
validated ROA payloads (VRPs) from a cache such as Routinator or StayRTR.

- `wire` decodes and encodes the messages of protocol versions 1 (RFC 8210)
  and 0 (RFC 6810).
- `session` runs one connection to a cache: version negotiation, full and
  incremental updates, polling and error reports. Bytes and the current time
  go in, actions come out. Sockets, reconnects and the choice between several
  caches stay with the caller.
- `table` holds the VRPs and tells whether a route is valid, invalid or not
  found (RFC 6811). `examples/vrps.rs` measures it with a real data set.

Router keys (BGPsec) are read and ignored. The code is fuzzed. Prefixes use
the types of `ansage-bgp`.

## License

MIT, see [LICENSE](LICENSE).
