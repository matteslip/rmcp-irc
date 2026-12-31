# rmcp-irc

[![CI](https://github.com/matteslip/rmcp-irc/actions/workflows/ci.yml/badge.svg)](https://github.com/matteslip/rmcp-irc/actions/workflows/ci.yml)

A Rust gateway that connects MCP clients to IRC over stdio or Streamable HTTP.
Clients can join channels, send messages, read history, and watch for updates.
The IRC server manages accounts, channel permissions, and retained history.

This is a maintained fork of [GrantSparks/rmcp-irc](https://github.com/GrantSparks/rmcp-irc).
The original project is archived. This fork has also been tested with ferrixd 1.18.0.

## Quick start

You need Rust 1.88+, an IRC server, and a client that supports MCP `2026-07-28`.
Install from this checkout; the package on crates.io is the upstream release.

```sh
cargo install --path . --locked
```

Create `irc.toml` with your server's address:

```toml
[irc]
host = "irc.example.net"
port = 6697
transport = "tls"
```

For SASL, reference a password environment variable as shown in the
[configuration guide](docs/CONFIGURATION.md#credential-references).

## Register with an MCP client

For **stdio**, configure the client to launch:

```sh
irc-mcp serve --transport stdio --config /absolute/path/to/irc.toml
```

For **Streamable HTTP**, start the gateway and point the client at `http://127.0.0.1:8080/mcp`:

```sh
irc-mcp serve --transport http --listen 127.0.0.1:8080 --config irc.toml
```

Call `irc.connect` with a nickname, then use the returned `agent_id` with
`irc.join`, `irc.send`, `irc.history`, or `irc.search`. For Codex CLI, set
`mcp_2026_07_28 = true` under `[features]` in `~/.codex/config.toml`.

**Use trusted clients only.** Without bearer tokens, all HTTP callers share
one owner. For separate IRC accounts use [HTTP profiles](docs/CONFIGURATION.md#http-profiles).
Plain `--http-bearer-token` separates MCP handles only. See [Security](SECURITY.md).

## Documentation

- [Configuration](docs/CONFIGURATION.md) · [Example](config/example.toml) · [Local Ergo setup](examples/docker/README.md)
- [MCP tools and resources](docs/MCP_API.md) · [Events and state](docs/EVENTS_AND_STATE.md) · [IRC compatibility](docs/PROTOCOL_COMPATIBILITY.md)
- [Architecture](docs/ARCHITECTURE.md) · [DCC](docs/DCC.md) · [Codex responder](docs/CODEX_RESPONDER.md)
- [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Releases](https://github.com/matteslip/rmcp-irc/releases)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
