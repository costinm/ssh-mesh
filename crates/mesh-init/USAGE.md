# mesh-init Usage Guide

`mesh-init` manages local background services, lifecycle, cgroup resources, and
socket activation. Service configs use strict TOML files with systemd-style
tables and a small set of mesh-init extensions.

See `CONFIG.md` for the complete supported field list.

## Quick Start

You can test `mesh-init` without installing it system-wide by providing a custom
config directory.

```bash
TEST_DIR=$(mktemp -d)

cat <<EOF > "$TEST_DIR/echo-service.toml"
[Service]
ExecStart = "/bin/sleep 3600"
OOMScoreAdjust = -900

[Resources]
MemoryMax = "64M"
EOF

export MESH_INIT_DIR="$TEST_DIR"
export RUST_LOG="info"
./target/debug/mesh-init &
```

As a regular user, `$HOME/etc/mesh-init` is used for configs and
`$HOME/.local/run/<service>/mesh.sock` for service sockets. The top cgroup slice is
`/sys/fs/cgroup/mesh.slice` and must be writable by the user running
`mesh-init`.

## Tests

```bash
bash crates/mesh-init/test.sh
```

Test configs live in `crates/mesh-init/testdata/`; built artifacts go under the
workspace `target/` directory.

## Client Commands

Use the `mesh` binary for service-control requests. The `mesh-init` binary is
the supervisor daemon, not the operator-facing service-control CLI.

```bash
./target/debug/mesh mesh-init mesh-init status
./target/debug/mesh mesh-init mesh-init start echo-service
./target/debug/mesh mesh-init mesh-init status echo-service
./target/debug/mesh mesh-init mesh-init stop echo-service
./target/debug/mesh mesh-init mesh-init reload
./target/debug/mesh mesh-init mesh-init shutdown
```

## Replacing `mesh-init` In Place (`pivot`)

`mesh-init.pivot` replaces the running supervisor via `execve(2)` while preserving
its PID (including PID 1), so you can upgrade `mesh-init`, hand off to `systemd`,
or switch root filesystems without rebooting:

```bash
# Re-exec mesh-init in place (upgrade via symlink such as /opt/ssh-mesh/bin/mesh-init)
mesh mesh-init mesh-init pivot

# Switch PID 1 to systemd (after stopping managed services, the default)
mesh mesh-init mesh-init pivot command=/sbin/init

# Switch root from initramfs (switch_root) or live root (pivot_root), auto-detected
mesh mesh-init mesh-init pivot root=/sysroot command=/sbin/init
```

When `root` is set, `mesh-init` inspects `/proc/self/mountinfo` to detect
whether `/` is an initramfs (`switch_root` via `MS_MOVE` + safe initramfs
cleanup) or a real root (`pivot_root`), unless overridden with `root_mode=`.
Use `stop_services=false` to keep running children alive across a self-upgrade.

## Runtime Configuration Directories (`config_dir`)

Add or remove workload directories at runtime without restarting `mesh-init`
(retained across `reload`):

```bash
# List active configuration directories
mesh mesh-init mesh-init config_dir action=list

# Enable an extra root-owned service directory
mesh mesh-init mesh-init config_dir action=add dir=/etc/mesh-init.d/extra

# Enable an unlocked user directory with enforced UID and default working dir
mesh mesh-init mesh-init config_dir action=add dir=/home/alice/etc/mesh-init uid=1001 workdir=/home/alice

# Enable a container-rooted service set (private mount namespace + chroot)
mesh mesh-init mesh-init config_dir action=add dir=/var/lib/pods/web/etc root_dir=/var/lib/pods/web/rootfs workdir=/app

# Disable a directory and stop all running services loaded from it
mesh mesh-init mesh-init config_dir action=remove dir=/home/alice/etc/mesh-init
```

## Socket Activation

Sockets are declared in the same `name.toml` file as the service by adding an
optional `[Socket]` table.

`Accept=false` passes listener FDs to the service using systemd activation
(`LISTEN_FDS`, starting at fd 3). `Accept=true` accepts each connection in
`mesh-init` and passes the accepted socket as stdin/stdout/stderr.

```toml
# activated_svc.toml
[Service]
ExecStart = "/bin/sh -c 'echo SUCCESS'"

[Socket]
Accept = true

[[Socket.Listen]]
Type = "stream"
Address = "14022"
```

Hybrid activation also uses `.toml` files, but accepted sockets are delivered
to the service's FVal4 `SOCK_SEQPACKET` socket (`.fval`) via `mesh.accepted_fd`
`(2000, 4)` with `SCM_RIGHTS`.

```toml
# hybrid_svc.toml
[Service]
ExecStart = "/opt/ssh-mesh/bin/hybrid_svc"
MeshActivationMode = "hybrid"
MeshActivationSocket = "/run/hybrid_svc/control.sock.fval"

[Socket]
Accept = true

[[Socket.Listen]]
Type = "stream"
Address = "/run/hybrid_svc/public.sock"
```

## Execution Mode

If you run `mesh-init` with arguments, it acts as a container supervisor. It
starts configured and socket-activated secondary services, exposes its normal
mesh control socket, and executes the command as its main child. When the main
child exits, mesh-init shuts down the remaining services and exits.

```bash
./target/debug/mesh-init sleep 5
```

In execution mode, `default.toml` in `$MESH_INIT_DIR` provides defaults for
the foreground command.

```toml
# $MESH_INIT_DIR/default.toml
[Service]
ExecStart = "_placeholder_"
User = "1000"
Group = "1000"
OOMScoreAdjust = -1000

[Resources]
MemoryMax = "256M"
CPUWeight = 100

[Environment]
RUST_LOG = "info"
```

Files named `init-*.toml` run before the main command and regular services.
Oneshot init services are setup work: `mesh-init` waits for them to finish
(they are started concurrently, but the main command starts only after they
all reach `Stopped`; a wedged setup service is skipped after 120 seconds with
a warning). Long-running init services are dependencies that stay up and do
not block the main command. Use `Type = "oneshot"` when `mesh-init` should
wait for completion and avoid restarting the init service.

```toml
# $MESH_INIT_DIR/init-setup.toml
[Service]
ExecStart = "/bin/sh -c 'mkdir -p /data/app && chown 1000:1000 /data/app'"
OOMScoreAdjust = -990
Type = "oneshot"
```

## Jobs

Run these commands on the target over the native FVal4 `SOCK_SEQPACKET` socket:

```sh
mi() { mesh --rpc-format fval unix:///run/mesh/mesh-init/mesh.sock.fval mesh-init "$@"; }
```

```sh
# As a regular user, run every hour, starting after 60 seconds.
mi schedule_job name=probe 'schedule={"minimum_latency_secs":60,"periodic_secs":3600}' 'argv=["/bin/sleep","5"]'
mi enqueue_work name=probe 'work={"id":"batch1","data":{"mode":"full"}}'
mi list_jobs
mi cancel_job name=probe

# As system, sync in the mail profile on each mail.changed event.
mi schedule_job name=sync 'constraints={"triggers":["mail.changed"]}' compartment=mail 'argv=["/opt/mail/bin/sync"]'

# As admin or root, schedule an installed root service (auto-persisted).
mi schedule_job name=backup service=backup 'schedule={"periodic_secs":86400}'
```

Use an absolute executable and separate arguments. Standard streams go to
`/dev/null`. An app's own commands stay in its compartment. Service jobs
take their command and identity from the unit. Use `mi start name=probe`
for immediate service startup and `mi status name=probe` to check it.

Use manual services with `Restart = "no"`. The scheduler retries failure
with backoff and waits for exit before counting the next period.
Each UID manages only its own jobs (64 per UID, 1024 total). Admitted
runtime jobs auto-persist (with supervisor-recorded caller UID/GID and no
extra permissions) under `MESH_INIT_JOBS_DIR` (root default
`/var/lib/mesh-init/jobs`; non-root default `$XDG_STATE_HOME/mesh-init/jobs`
or `$HOME/.local/state/mesh-init/jobs`), reload on startup with queued work
(intervals restart at load), and are automatically removed on terminal
completion, `max_retries` failure, or `cancel_job`. See [recovery](RECOVERY.md).
