# docker-secrets-engine-shim

[![CI](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/ci.yml/badge.svg)](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/chadsr/docker-secrets-engine-shim/graph/badge.svg?token=5YTGXDVVJD)](https://codecov.io/gh/chadsr/docker-secrets-engine-shim)
[![Dependabot](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/dependabot/dependabot-updates/badge.svg)](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/dependabot/dependabot-updates)

An open-source stand-in for Docker's [secrets engine](https://github.com/docker/secrets-engine) on Docker Engine,
built on the official SDK.
Secrets are referenced as `se://NAME`, which keeps secret literals out of Compose files, `.env` files and shell history.

## Prerequisites

- Linux with Docker Engine 29.2+
- A credential helper from [docker-credential-helpers](https://github.com/docker/docker-credential-helpers),
  set as `credsStore` in `~/.docker/config.json` as for `docker login`: `pass` (works headless) or `secretservice`

## Install

From the [AUR](https://aur.archlinux.org/packages/docker-secrets-engine-shim):

```bash
yay -S docker-secrets-engine-shim
```

Or from source (Go, version in `go.mod`):

```bash
make all
sudo install -Dm755 dist/docker-secrets-engine-shim /usr/bin/docker-secrets-engine-shim
sudo ln -sf docker-secrets-engine-shim /usr/bin/docker-pass
mkdir -p ~/.docker/cli-plugins
ln -sf /usr/bin/docker-secrets-engine-shim ~/.docker/cli-plugins/docker-pass

# the dockerd plugin is found via nri-opts.plugin-path in daemon.json
sudo install -d /usr/lib/docker/nri-plugins
sudo ln -sf /usr/bin/docker-secrets-engine-shim /usr/lib/docker/nri-plugins/10-secrets-engine
```

### Enable se:// resolution in containers

Merge `"nri-opts": {"enable": true, "plugin-path": "/usr/lib/docker/nri-plugins"}` into `/etc/docker/daemon.json`:

```bash
sudo install -d /etc/docker/nri/conf.d
echo "uid: $(id -u)" | sudo tee /etc/docker/nri/conf.d/10-secrets-engine.conf   # secrets come from this user's store
sudo systemctl restart docker
```

## Usage

Start the daemon (as a user service with the unit from `packaging/systemd/user/`, or in the foreground):

```bash
docker-secrets-engine-shim
```

```bash
printf '%s' 's3cr3t' | docker pass set mytoken
docker run --rm -e TOKEN=se://mytoken alpine sh -c 'echo $TOKEN'   # s3cr3t
TOKEN=se://mytoken docker pass run -- env | grep TOKEN             # without dockerd
```

`-e NAME=` stays empty; write `-e NAME=se://NAME`.
`set id=value` also works, but leaves the value in shell history and the process list.

```text
docker pass set id[=value]        set a secret; without =value it reads stdin, or prompts
docker pass get NAME              show a secret, masked unless --reveal
docker pass ls                    list secrets
docker pass rm NAME...            remove secrets
docker pass run -- CMD [ARGS...]  run CMD with the se:// references in its environment resolved
docker pass version               show version information
```

## How it works

One binary, three entry points, chosen by its file name:

| Entry point | Role |
|---|---|
| `docker-secrets-engine-shim` | Daemon, run as a user service |
| `docker-pass` | Docker CLI plugin |
| `10-secrets-engine` | dockerd NRI plugin |

The daemon also listens on `$XDG_CACHE_HOME/docker-secrets-engine/engine.sock`, where Docker MCP connects.

## Security

Secrets live in your credential helper store under `docker-pass://` keys,
apart from the `docker login` credentials there.

> [!IMPORTANT]
> Access is per user, not per container: any process running as you or root can resolve any of your secrets.

## Differences from the official engine

- Linux Docker Engine only (for now)
- Trusts the daemon by peer UID, not by binary signature
- Stores secrets via credential helpers, with the same limits as `docker login`: about 64 KiB of UTF-8 without NUL;
  `pass` also trims trailing newlines
- Single user per host (the official Docker CE support has the same limitation)
- No plugins beyond `docker pass` (`docker-auth`, 1Password, CI secrets) and no signed packages
- No secret metadata: `docker pass set --metadata` fails
- Containers with `se://` fail to start while the daemon is down

## Development

```bash
make test              # unit tests
make test-integration  # real pass and secretservice backends; needs pass, gpg, gnome-keyring, dbus and libsecret headers
```
