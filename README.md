# Docker Secrets Engine Shim

[![CI](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/ci.yml/badge.svg)](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/chadsr/docker-secrets-engine-shim/graph/badge.svg?token=5YTGXDVVJD)](https://codecov.io/gh/chadsr/docker-secrets-engine-shim)
[![Dependabot](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/dependabot/dependabot-updates/badge.svg)](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/dependabot/dependabot-updates)

An open source stand-in for Docker's [secrets engine](https://github.com/docker/secrets-engine),
built on the official SDK.

The `se://NAME` form keeps secret literals out of Compose files, `.env` files and shell history.

## Prerequisites

- Linux with Docker Engine 29.2+ running as root
- A credential helper from [docker-credential-helpers](https://github.com/docker/docker-credential-helpers),
  set as `credsStore` in `~/.docker/config.json`.

## Install

From the [AUR](https://aur.archlinux.org/packages/docker-secrets-engine-shim):

```bash
yay -S docker-secrets-engine-shim
```

Or build from source with the Go version in `go.mod`:

```bash
make all
sudo install -Dm755 dist/docker-secrets-engine-shim /usr/bin/docker-secrets-engine-shim
sudo install -Dm644 LICENSE /usr/share/licenses/docker-secrets-engine-shim/LICENSE
mkdir -p ~/.docker/cli-plugins
ln -sf /usr/bin/docker-secrets-engine-shim ~/.docker/cli-plugins/docker-pass

# the daemon, as a user service
install -Dm644 packaging/systemd/user/docker-secrets-engine-shim.service ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now docker-secrets-engine-shim

# the dockerd plugin is found via nri-opts.plugin-path in daemon.json
sudo install -d /usr/lib/docker/nri-plugins
sudo ln -sf /usr/bin/docker-secrets-engine-shim /usr/lib/docker/nri-plugins/10-secrets-engine
```

### Enable se:// resolution in containers

Add `"nri-opts": {"enable": true, "plugin-path": "/usr/lib/docker/nri-plugins"}` to `/etc/docker/daemon.json` by hand,
creating the file if needed:

```bash
sudo install -d /etc/docker/nri/conf.d
# Run this from your own shell, not root
echo "uid: ${SUDO_UID:-$(id -u)}" | sudo tee /etc/docker/nri/conf.d/10-secrets-engine.conf
sudo dockerd --validate --config-file=/etc/docker/daemon.json
sudo systemctl restart docker   # stops the running containers
```

### Uninstall

Remove `nri-opts` from `/etc/docker/daemon.json`, then:

```bash
systemctl --user disable --now docker-secrets-engine-shim
rm -f ~/.config/systemd/user/docker-secrets-engine-shim.service && systemctl --user daemon-reload
sudo rm -f /etc/docker/nri/conf.d/10-secrets-engine.conf /usr/lib/docker/nri-plugins/10-secrets-engine
sudo systemctl restart docker
sudo rm -f /usr/bin/docker-secrets-engine-shim /usr/share/licenses/docker-secrets-engine-shim/LICENSE
rm -f ~/.docker/cli-plugins/docker-pass
rm -rf "${XDG_CACHE_HOME:-$HOME/.cache}"/docker-secrets-engine
```

## Usage

Start the daemon, in the foreground or as a user service with the unit from `packaging/systemd/user/`:

```bash
docker-secrets-engine-shim
```

```bash
printf '%s' 's3cr3t' | docker pass set mytoken
docker run --rm -e TOKEN=se://mytoken alpine sh -c 'echo $TOKEN'   # s3cr3t
TOKEN=se://mytoken docker pass run -- env | grep TOKEN             # without dockerd
```

```text
docker pass set id[=value]        set a secret; without =value it reads stdin, or prompts
docker pass get NAME              show a secret, masked unless --reveal
docker pass ls                    list secrets
docker pass rm NAME...            remove secrets
docker pass run -- CMD [ARGS...]  run CMD with the se:// references in its environment resolved
docker pass version               show version information
docker pass plugins ls            list plugins
```

## How it works

One binary serves three roles, chosen by its filename:

| Filename | Role |
|---|---|
| `docker-secrets-engine-shim` | The daemon, which resolves `se://` references. Run it as a user service. |
| `docker-pass` | The `docker pass` plugin. |
| `10-secrets-engine` | The Docker daemon plugin that resolves `se://` in container environments. |

## Security

Secrets stay in the credential helper you already use for `docker login`.
Only processes running as you or root can ask the daemon to resolve them.

## Differences from the official engine

- Linux Docker Engine only, for now
- Your Docker credential helper stores the secrets
- No plugins support beyond `docker pass`
- No support for secret metadata
- Containers with `se://` won't start while the daemon is down, or NRI is not set up
- Secret values must be UTF-8 text
- It's open source

## Development

```bash
make test              # unit tests
make test-integration  # needs pass, gpg, gnome-keyring, dbus and libsecret headers
hk check --all         # lint and format checks; needs the libsecret headers too
```
