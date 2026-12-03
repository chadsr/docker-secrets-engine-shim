# docker-secrets-engine-shim

[![CI](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/ci.yml/badge.svg)](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/chadsr/docker-secrets-engine-shim/graph/badge.svg?token=5YTGXDVVJD)](https://codecov.io/gh/chadsr/docker-secrets-engine-shim)
[![Dependabot](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/dependabot/dependabot-updates/badge.svg)](https://github.com/chadsr/docker-secrets-engine-shim/actions/workflows/dependabot/dependabot-updates)

An open-source stand-in for Docker's [secrets engine](https://github.com/docker/secrets-engine) on Docker Engine,
built on the official SDK.
Secrets are referenced as `se://NAME`, which keeps secret literals out of Compose files, `.env` files and shell history.

## Prerequisites

- Linux with Docker Engine 29.2+ in rootful mode
- A credential helper from [docker-credential-helpers](https://github.com/docker/docker-credential-helpers),
  set as `credsStore` in `~/.docker/config.json` as for `docker login`: `pass`
  (works headless with a passphrase-less GPG key) or `secretservice`

## Install

From the [AUR](https://aur.archlinux.org/packages/docker-secrets-engine-shim):

```bash
yay -S docker-secrets-engine-shim
```

Or from source (Go, version in `go.mod`):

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

Add `"nri-opts": {"enable": true, "plugin-path": "/usr/lib/docker/nri-plugins"}` to `/etc/docker/daemon.json` by hand
(create the file if missing, back it up if not), then:

```bash
sudo install -d /etc/docker/nri/conf.d
# The uid selects the store, and 0 is root's: run this from your own shell, not a root shell.
echo "uid: ${SUDO_UID:-$(id -u)}" | sudo tee /etc/docker/nri/conf.d/10-secrets-engine.conf
sudo dockerd --validate --config-file=/etc/docker/daemon.json
sudo systemctl restart docker   # stops the running containers
```

### Uninstall

Remove `nri-opts` from `/etc/docker/daemon.json`, then:

```bash
systemctl --user disable --now docker-secrets-engine-shim   # only when it runs as a user service
rm -f ~/.config/systemd/user/docker-secrets-engine-shim.service && systemctl --user daemon-reload
sudo rm -f /etc/docker/nri/conf.d/10-secrets-engine.conf /usr/lib/docker/nri-plugins/10-secrets-engine
sudo dockerd --validate --config-file=/etc/docker/daemon.json
sudo systemctl restart docker   # stops the running containers
sudo rm -f /usr/bin/docker-secrets-engine-shim /usr/share/licenses/docker-secrets-engine-shim/LICENSE
rm -f ~/.docker/cli-plugins/docker-pass
rm -rf "${XDG_CACHE_HOME:-$HOME/.cache}"/docker-secrets-engine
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
docker pass plugins ls            list the plugins the daemon serves
```

`docker pass plugins enable|disable` always fails: `docker pass` is built into the daemon and cannot be switched off.

## How it works

One binary serves three roles, chosen by its file name:

| File name | Role |
|---|---|
| `docker-secrets-engine-shim` | The daemon, which resolves `se://` references. Run it as a user service. |
| `docker-pass` | The `docker pass` CLI plugin. |
| `10-secrets-engine` | The dockerd plugin that resolves `se://` in container environments. |

## Security

Secrets stay in the credential helper you already use for `docker login`.
Only processes running as you or root can ask the daemon to resolve them.

## Differences from the official engine

- Linux Docker Engine only (for now)
- No plugins beyond `docker pass` (`docker-auth`, 1Password, CI secrets)
- No secret metadata: `docker pass set --metadata` fails
- Containers with `se://` fail to start while the daemon is down or the NRI drop-in is invalid
- Of several matching secrets, `run` and containers get the one with the lowest ID
- Secrets go through the credential helper named by `credsStore`; the official engine uses the system keychain
  (Secret Service on Linux)
- Secret values must be valid UTF-8 without NUL bytes: no raw binary values

## Development

```bash
make test              # unit tests
make test-integration  # real pass and secretservice backends; needs pass, gpg, gnome-keyring, dbus and libsecret headers
hk check --all         # lint and format checks; needs the libsecret headers too
```
