#!/bin/sh
# Exercise the production entrypoint against a fresh PostgreSQL on a private Docker network.
# Usage: sh scripts/check-image.sh slipway-check linux/amd64
set -eu
image=${1:?Supply the local image tag}
platform=${2:?Supply linux/amd64 or linux/arm64}
work=$(mktemp -d)
network=
db=
app=
cleanup() {
  set +e
  if [ -n "$app" ]; then docker rm -fv "$app" >/dev/null; fi
  if [ -n "$db" ]; then docker rm -fv "$db" >/dev/null; fi
  if [ -n "$network" ]; then docker network rm "$network" >/dev/null; fi
  rm -f "$work/app.env" "$work/db.env"
  rmdir "$work"
}
trap cleanup EXIT
docker run --rm --network none --platform "$platform" --entrypoint slipway "$image" generate-secrets > "$work/app.env"
grep '^POSTGRES_PASSWORD=' "$work/app.env" > "$work/db.env"
network=$(docker network create --internal "slipway-check-$(basename "$work")")
db=$(docker run -d --network "$network" --network-alias db --env-file "$work/db.env" postgres:17-alpine)
for i in $(seq 1 60); do
  if docker exec "$db" pg_isready -qh 127.0.0.1 -U postgres; then break; fi
  if [ "$i" = 60 ]; then docker logs "$db"; exit 1; fi
  sleep 1
done
echo 'SLIPWAY_DATABASE_URL=postgresql+asyncpg://postgres@db:5432/postgres' >> "$work/app.env"
sed 's/^POSTGRES_PASSWORD=/SLIPWAY_DATABASE_PASSWORD=/' "$work/db.env" >> "$work/app.env"
app=$(docker run -d --network "$network" --platform "$platform" --env-file "$work/app.env" \
  --health-interval 2s --health-start-period 45s "$image")
for i in $(seq 1 90); do
  if [ "$(docker inspect --format '{{.State.Health.Status}}' "$app")" = healthy ]; then
    docker exec "$app" alembic check
    exit 0
  fi
  if [ "$(docker inspect --format '{{.State.Running}}' "$app")" != true ]; then break; fi
  sleep 1
done
docker logs "$app"
exit 1
