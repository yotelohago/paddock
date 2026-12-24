# Containers (Docker and Podman)

Paddock shows the Docker and Podman containers of every machine with an
agent, and lets an admin start, stop and remove them, pull and remove
images, drive compose projects and deploy saved `docker run` setups
("runners"). (Running the agent *inside* a container is a different topic:
see [container.md](container.md).)

Nothing about containers is stored on the hub. The machine's engines and
their counts travel in its inventory; everything else is asked of the agent
while an admin looks at it, exactly like the process list.

## Engines the agent finds

The agent runs as root and looks for the engines' API sockets:

| System | Sockets |
|---|---|
| Linux | `/var/run/docker.sock`, `/run/podman/podman.sock`, each user's `/run/user/<uid>/docker.sock` (rootless Docker) and `/run/user/<uid>/podman/podman.sock` (rootless Podman) |
| macOS | `/var/run/docker.sock`, and per user: Docker Desktop (`~/.docker/run/docker.sock`), OrbStack, Colima, Rancher Desktop, Podman machine |

Both engines serve the Docker Engine API on these sockets, so the agent
speaks one API to both (Go's standard library over a unix socket; no Docker
SDK). It asks `/version` which engine answers (Podman says so), and a socket
reached twice through a symlink counts once.

Rootful Podman usually has no socket running (`podman.socket` is opt-in).
When root's own `podman` is installed (in a system directory only root can
change, never a user's Homebrew or Linuxbrew) and no rootful socket exists,
the agent starts `podman system service --time=60` on a private socket
while it is being asked; the service stops on its own after a minute
without requests.
Rootless Podman is found only when that user's `podman.socket` is active
(`systemctl --user enable --now podman.socket`).

Each engine gets an id on its machine: `docker`, `podman`, or
`<kind>@<user>` for a user's own engine (`podman@alex`,
`docker@alex.orbstack`).

The inventory carries `containerEngines`: id, kind, version, rootless/user,
running/stopped/paused counts, image count, whether a compose tool is
installed, and an error when the engine didn't answer. The machine
summary repeats them, so apps can list every machine with an engine
without asking anything.

## Reading (live)

`GET /api/v1/machines/{id}/containers[?engine=<id>&stats=1]` asks the agent
for an overview: engines, containers (name, image, state, status, created,
started/finished, exit code, restart policy, ports, named volumes, compose
project and service), images (tags, size, created, how many containers use
each, dangling), volumes (driver, compose project, in use) and compose
projects (from the containers' `com.docker.compose.*` labels: directory,
config files, services, running/total). With `stats=1` running containers
also get CPU (% of one core), memory (without page cache, like
`docker stats`), limit, network bytes and PIDs.

`GET /api/v1/machines/{id}/containers/{container}/logs?engine=<id>&tail=200[&since=<RFC 3339>]`
returns a container's latest lines with timestamps and stream
(stdout/stderr). Apps **follow** a container by asking again every couple
of seconds with `since` set to the last line's time: the agent keeps no
state between requests, so following stops the moment the view closes, and
a forgotten view costs nothing on the machine. Answers are capped
(5,000 lines, 512 KiB, 4 KiB per line; the newest lines are kept).

Opening a container's logs is written to the audit log (`container.logs`);
the follow-up reads are not. Both endpoints answer 409 when the machine
isn't connected and 504 when the agent doesn't answer (an older agent that
predates containers).

## Changing (signed commands)

Changes are a signed command of kind `container`
([containerArgs.schema.json](../protocol/schema/containerArgs.schema.json)),
approved with Touch ID / Face ID like any other command. The hub checks the
args before queueing, and the agent checks them again before acting.
Read-only agents have no command runner and refuse them.

| action | args | how |
|---|---|---|
| `start`, `stop`, `restart`, `kill`, `remove` (`force`) | `container` | Engine API |
| `imageRemove` (`force`), `imagePull` | `image` | Engine API (pull progress is the command's output) |
| `composeUp` (`up -d`), `composeDown`, `composeRestart`, `composePull` | `project` | compose CLI |
| `run` | `run` (a runner spec) | `docker`/`podman` CLI |

Compose actions take only the project's name. The agent reads the project's
working directory and config files from its containers' labels on the
machine, checks they still exist, and runs
`docker -H unix://<socket> compose -p <project> --project-directory <dir> -f <file>… <verb>`
(or `docker-compose` with `DOCKER_HOST`). A project whose containers were all
removed can't be brought up again this way (nothing says where it lives).

The compose and `run` CLIs run as the engine's owner: the user its socket
belongs to (after symlinks, so Docker Desktop's `/var/run/docker.sock` on a
Mac is that user's engine), with that user's own tools. Only the machine's
own engine (a socket owned by root) runs them as root, and then compose
acts only on projects only root can change: the directory and every
compose file, and each directory above them, must be owned by root and not
writable by group or others. A project of root's engine in a user's home
(`/home/alex/app`) is refused: move it (e.g. to `/srv/app`), or run it on
that user's rootless engine. Compose isn't offered as root either when a
compose plugin the docker CLI could pick is one a user can change.

A runner is a saved `docker run`: image, name, ports, environment, volumes,
restart policy, extra options and command, each part its own argument and
never a shell string. Ids, names and image references can't start with `-`,
and no argument may carry a newline or NUL. The agent runs
`<cli> -H unix://<socket> run -d …` as an argv list. Runners are kept on
the admin's device (not on the hub) and can be deployed to several machines
in one signed batch.

Note that a runner's environment values travel in the signed command, so
they are kept in the hub's command record and audit log like a script's
text: don't put secrets in a runner; use machine secrets instead.
