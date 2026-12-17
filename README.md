# Docker Secrets Engine Shim

[![CI](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/ci.yml/badge.svg)](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/chadsr/docker-secrets-engine-shim/graph/badge.svg?token=5YTGXDVVJD)](https://codecov.io/gh/chadsr/docker-secrets-engine-shim)
[![Dependabot](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/dependabot/dependabot-updates/badge.svg)](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/dependabot/dependabot-updates)

Unofficial [Docker secrets-engine](https://github.com/docker/secrets-engine) implementation,
via [docker-credential-helpers](https://github.com/docker/docker-credential-helpers).

The `se://NAME` form keeps secret literals out of Compose files, `.env` files and shell history.

## Prerequisites

- Linux with Docker Engine 29.2+ running as root
- A credential helper from [docker-credential-helpers](https://github.com/docker/docker-credential-helpers),
  set as `credsStore` in `~/.docker/config.json`.

## Install

The `.deb` and `.rpm` conflict with Docker's own `docker-secrets-engine` packages,
because both daemons listen on the same socket.

> [!NOTE]
> Release assets come with a build provenance attestation.
> To check one, run `gh attestation verify <file> --repo chadsr/docker-secrets-engine-shim`.

### Debian, Ubuntu

Install the `.deb` from the [releases page](https://github.com/chadsr/docker-secrets-engine-shim/releases/latest):

```bash
sudo apt install ./docker-secrets-engine-shim_<version>_linux_amd64.deb
```

### Fedora, RHEL

Install the `.rpm` from the [releases page](https://github.com/chadsr/docker-secrets-engine-shim/releases/latest):

```bash
sudo dnf install ./docker-secrets-engine-shim_<version>_linux_amd64.rpm
```

### Arch

Install the package from the [AUR](https://aur.archlinux.org/packages/docker-secrets-engine-shim):

```bash
yay -S docker-secrets-engine-shim
```

### From source

See [Development](#development).

### Set up

1. Start the daemon as a user service:

   ```bash
   systemctl --user daemon-reload && systemctl --user enable --now docker-secrets-engine-shim
   ```

2. To resolve `se://` in containers, add `"nri-opts": {"enable": true}` to `/etc/docker/daemon.json` by hand,
   creating the file if needed.
   Arch places the daemon plugin under `/usr/lib/docker/nri-plugins`,
   so also add `"plugin-path": "/usr/lib/docker/nri-plugins"` to `nri-opts`.
   Then run:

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
sudo apt remove docker-secrets-engine-shim   # Debian, Ubuntu
sudo dnf remove docker-secrets-engine-shim   # Fedora, RHEL
yay -R docker-secrets-engine-shim            # Arch

sudo rm -f /etc/docker/nri/conf.d/10-secrets-engine.conf /usr/lib/docker/nri-plugins/10-secrets-engine
sudo systemctl restart docker   # stops the running containers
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

To build and install from source, you need the Go version in `go.mod` and goreleaser, both installed by `mise install`:

```bash
make all
sudo install -Dm755 dist/docker-secrets-engine-shim /usr/bin/docker-secrets-engine-shim
sudo install -Dm644 LICENSE /usr/share/licenses/docker-secrets-engine-shim/LICENSE
install -Dm644 packaging/systemd/user/docker-secrets-engine-shim.service ~/.config/systemd/user/
sudo install -d /usr/libexec/docker/cli-plugins /usr/libexec/docker/nri-plugins
sudo ln -sf /usr/bin/docker-secrets-engine-shim /usr/libexec/docker/cli-plugins/docker-pass
sudo ln -sf /usr/bin/docker-secrets-engine-shim /usr/libexec/docker/nri-plugins/10-secrets-engine
```

Then continue with [Set up](#set-up).
To uninstall, delete these files instead of the package.
