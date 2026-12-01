# docker-secrets-engine-shim

An open-source stand-in for Docker's secrets engine, backed by official Docker credential helpers

[![CI](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/ci.yml/badge.svg)](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/chadsr/docker-secrets-engine-shim/graph/badge.svg?token=5YTGXDVVJD)](https://codecov.io/gh/chadsr/docker-secrets-engine-shim)
[![Dependabot](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/dependabot/dependabot-updates/badge.svg)](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/dependabot)

[Install](#install) • [Usage](#usage) • [How it works](#how-it-works) • [Troubleshooting](#troubleshooting) •
[Differences](#differences-from-the-official-engine)

Docker's [secrets engine](https://github.com/docker/secrets-engine) resolves `se://` references when a container starts,
keeping secret literals out of Compose files, `.env` files and shell history.
Docker ships it only as a proprietary prebuilt binary, so this project is an unofficial alternative:
the same core features on Docker Engine for Linux,
as a thin layer over the official secrets-engine SDK
and [docker-credential-helpers](https://github.com/docker/docker-credential-helpers).

## Features

- **`se://` resolution at container start** through a dockerd plugin; an unresolvable secret fails the container
- **`docker pass`** CLI plugin to manage secrets: `set`, `get`, `ls`, `rm`, `run`
- **Per-user daemon** built on the official secrets-engine Go SDK
- **Storage in your credential helper** (`pass`, `secretservice`), kept apart from `docker login` credentials
- **Docker MCP interop**: `docker mcp secret` talks to the same daemon

## Prerequisites

- Linux with Docker Engine 29.2+
- A credential helper from [docker-credential-helpers](https://github.com/docker/docker-credential-helpers),
  selected by `credsStore` in `~/.docker/config.json` as for `docker login`: `pass` (works headless) or `secretservice`
  (e.g. GNOME Keyring).
  Per-registry `credHelpers` entries are not used.

## Install

### Arch Linux

[docker-secrets-engine-shim](https://aur.archlinux.org/packages/docker-secrets-engine-shim) is available on the AUR:

```bash
yay -S docker-secrets-engine-shim
```

### Build from source

Needs Go 1.27.3+, as declared in `go.mod`.

```bash
make all    # dist/docker-secrets-engine-shim

sudo install -Dm755 dist/docker-secrets-engine-shim /usr/bin/docker-secrets-engine-shim
sudo ln -sf docker-secrets-engine-shim /usr/bin/docker-pass
mkdir -p ~/.docker/cli-plugins
ln -sf /usr/bin/docker-secrets-engine-shim ~/.docker/cli-plugins/docker-pass

# the dockerd plugin is found via nri-opts.plugin-path in daemon.json
sudo install -d /usr/lib/docker/nri-plugins
sudo ln -sf /usr/bin/docker-secrets-engine-shim /usr/lib/docker/nri-plugins/10-secrets-engine
```

## Enable se:// resolution in containers

```bash
sudo install -d /etc/docker/nri/conf.d
echo "uid: $(id -u)" | sudo tee /etc/docker/nri/conf.d/10-secrets-engine.conf
echo '{"nri-opts":{"enable":true,"plugin-path":"/usr/lib/docker/nri-plugins"}}' | sudo tee /etc/docker/daemon.json   # merge if one exists
sudo systemctl restart docker
```

## Usage

Start the daemon:

```bash
docker-secrets-engine-shim
# or, with the unit from packaging/systemd/user/:
cp packaging/systemd/user/docker-secrets-engine-shim.service ~/.config/systemd/user/
systemctl --user enable --now docker-secrets-engine-shim.service
```

Then:

```bash
printf '%s' 's3cr3t' | docker pass set mytoken   # reads stdin; `docker pass set mytoken` prompts instead
docker run --rm -e TOKEN=se://mytoken alpine sh -c 'echo $TOKEN'   # s3cr3t
TOKEN=se://mytoken docker pass run -- env | grep TOKEN             # resolve without dockerd
docker mcp secret set apikey=sk-...                                # mcp-gateway interop
```

`docker pass set mytoken=s3cr3t` also works, but leaves the value in shell history and in the process list.

### Commands

```text
docker pass set id[=value]        set a secret; without =value it reads stdin, or prompts
docker pass get NAME              show a secret, masked unless --reveal
docker pass ls                    list secrets
docker pass rm NAME...            remove secrets
docker pass run -- CMD [ARGS...]  run CMD with the se:// references in its environment resolved
docker pass version               show version information
docker pass plugins               ls, enable, disable: manage secrets engine plugins
```

`docker pass run` also takes repeatable `--env-file FILE` (dotenv) and `-e KEY=VALUE` options.

## How it works

One binary, three entry points, chosen by its file name:

| Entry point | Runs as | Role |
|---|---|---|
| `docker-secrets-engine-shim` | user service | Daemon that resolves `se://` names through the credential helper |
| `docker-pass` | Docker CLI plugin | The `docker pass` commands |
| `10-secrets-engine` | dockerd NRI plugin | Replaces `se://NAME` environment values with the resolved secret at container creation |

The NRI plugin and `docker pass` reach the daemon on the abstract Unix socket
`@docker-secrets-engine/<uid>/daemon.sock`; Docker MCP uses `$XDG_CACHE_HOME/docker-secrets-engine/engine.sock`.
The `uid` in the NRI conf file decides whose daemon answers.

Set `SECRETS_ENGINE_SHIM_LOG_LEVEL` (e.g. `debug`) to change the daemon's log verbosity.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `docker: 'pass' is not a docker command` | Link the CLI plugin into `~/.docker/cli-plugins` |
| A container gets the literal `se://…` value | [Enable NRI](#enable-se-resolution-in-containers) and link the plugin into `/usr/lib/docker/nri-plugins` |
| Container creation fails with `secret not found` | Run `docker pass set NAME` as the user from the NRI `uid` setting, with that user's daemon running |

## Security

The daemon only accepts connections from your own user and root.
Secrets live in your credential helper store under `docker-pass://` keys,
separate from the `docker login` credentials there, which `docker pass` never lists, reads, or replaces.

> [!IMPORTANT]
> Access is per user, not per container: any process running as you or root can resolve any of your secrets.

## Differences from the official engine

- Stores secrets via credential helpers instead of the engine's own keychain integration
- Single user per host (the official Docker CE support has the same limitation)
- No `docker-auth` or 1Password plugin - only support
  for [docker-credential-helpers](https://github.com/docker/docker-credential-helpers)
- No secret metadata: `docker pass set --metadata` fails, since credential helpers cannot store it
- Helper limits apply as they do to `docker login`: values up to about 64 KiB of valid UTF-8;
  `pass` also trims trailing newlines and takes IDs only up to about 180 characters,
  `secretservice` cuts at the first NUL byte

## Development

```bash
make all               # build dist/docker-secrets-engine-shim
make test              # unit tests
make test-integration  # real pass and secretservice backends; needs pass, gpg, gnome-keyring, dbus and libsecret headers
```
