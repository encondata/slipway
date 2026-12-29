# Community apps

Slipway can run apps other people publish, two ways:

- **A public GitHub repository, by URL.** Repositories → **Add by URL** takes `https://github.com/owner/project`,
  `owner/project` or an SSH remote. Slipway reads the repository with your linked GitHub account, else
  `SLIPWAY_GITHUB_SERVICE_TOKEN`, else anonymously (enough for a public repository), stores it by its GitHub
  id like a synced one, and detects its Dockerfile, compose file or `slipway.yml`. From then on it deploys like
  your own repositories. Adding the same repository again refreshes it. API: `POST /api/v1/repositories/import`
  with `{"url": "..."}` (needs `repos:sync`). Without any token GitHub allows about 60 requests an hour from one
  address, so on a busy install set a service token.

  Instances → Create Instance takes the same URL under **Repository** (**Use this repository**), adding it and
  selecting it in one step. A compose file is looked for at the root, then in a `docker/`, `deploy/`,
  `deployment/`, `.docker/` or `compose/` folder (immich-app/immich keeps `docker/docker-compose.yml`); the
  compose file path is from the repository's root and Compose runs in its folder. When that folder has a sample
  `.env` (`example.env`, `.env.example`, `.env.sample` and the like), the form lists its variables and
  **Fill variables** adds them to the instance's environment: a relative folder such as `./library` becomes
  `<instance folder>/data/library`, since the release directory is replaced on every deploy, and a variable named
  `…PASSWORD` or `…SECRET` gets a random value. API: `GET /api/v1/repositories/{id}/compose-env?branch=...&compose_file=...`.
  **Show the compose file** shows the file itself, and lets you change it for this instance without forking the
  project (see [the README](../README.md#preparing-a-host)).
- **A container image.** Instances → Create Instance → **Container image** (or Repositories → **Run an image**)
  takes `nginx:1.27`, `linuxserver/jellyfin`, `lscr.io/linuxserver/jellyfin:latest`, `ghcr.io/owner/app:v2`,
  `name@sha256:…` or a `hub.docker.com` page. **Look up** reads the image's exposed ports, volumes and default
  variables from the registry and can fill in the port and volume mappings (check the host ports and volume names
  before deploying). Each form suggests separate named volumes for its instance and keeps any mounts you
  already entered for those paths. Saved names stay the same on later deploys. To reuse data on this host,
  enter the existing volume name and confirm it when saving. API: `POST /api/v1/instances` with `"build_source": "image"`, `"image": "..."` and no
  `repository_id`; `GET /api/v1/images/inspect?ref=...` returns what the form shows.

## How an image is deployed

Each deploy resolves the tag to the image's digest on the registry (anonymously, as a public image allows), then
deploys a release whose Dockerfile is `FROM <image>@<digest>`: the host pulls exactly that image, and the
container runs with the instance's variables, ports, volumes and hostnames like a Dockerfile instance's. The
deployment's commit columns hold the first 40 hex digits of the digest, so the deployments list shows which image
ran; a retry deploys the digest its first attempt resolved. Deploy again to pick up a newer image behind the same
tag; change the tag on the instance's edit page to move to another version.

Only public images on registries Slipway knows are read: Docker Hub, GHCR, lscr.io, Quay, GCR, GitLab, ECR Public,
MCR and registry.k8s.io. `SLIPWAY_IMAGE_REGISTRIES=registry.example.com,other.example` adds others (they must
serve HTTPS and allow anonymous pulls). Private images and registry credentials are not supported yet.

An instance of an image can't be turned into one of a repository or the other way round, and images are standalone
instances only: an environment runs an app from a repository's `slipway.yml`.

## Trust

Both run code someone else wrote with the access you give it: a compose file can mount the host's filesystem,
and an image runs whatever its publisher built into it. Read a project's Dockerfile and compose file before you
deploy it, prefer a release tag to a moving branch, pin an image by tag or digest, and give a container only the
folders it needs.
