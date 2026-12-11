# misc/

## `udptunnel` (SysV init script)

This is a Debian/Ubuntu SysV-style init script for running udptunnel as a
service at boot. It is **not** portable to other init systems and makes two
hard assumptions you must check before using it:

* It runs `/usr/local/udptunnel/udptunnel` with a `config.json` in that
  directory (`DAEMON_PATH` and `DAEMON_BINARY` at the top of the script).
* It sources `/lib/lsb/init-functions`, so it only works on systems that still
  provide LSB init helpers (most current Debian/Ubuntu releases use systemd and
  do not need it).

It is provided as a reference, not installed by anything. Most deployments
should use a systemd unit instead. A minimal one:

```ini
[Unit]
Description=udptunnel
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/udptunnel /etc/udptunnel/config.json
Restart=on-failure
# The daemon needs to create a TUN device and run `ip`.
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

`build.sh` writes architecture-named binaries (`dist/udptunnel-amd64`,
`dist/udptunnel-armv7hf`, `dist/udptunnel-arm64`); install the one for your
host as the `udptunnel` binary the unit or init script runs. The config is the
same JSON described in the main README (`Server`, `TunnelAddress`,
`TunnelNetwork`, `AllowedClients`, `Secret`, ...); put it at
`/etc/udptunnel/config.json`, owned by root, mode `0600` because it contains
secrets.
