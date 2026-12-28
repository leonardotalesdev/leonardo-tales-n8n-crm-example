#!/bin/bash
# Review this script before running it from the example directory as a regular user.
set -euo pipefail
umask 077
test "$#" -eq 1 && test -t 0 && test -t 1 || { echo 'Usage: bash run.sh RUN_ID in a terminal' >&2; exit 2; }
run=$1
[[ "$run" =~ ^(recovery|evidence)-[0-9a-f]{12}$ ]] || exit 2
test -x /usr/bin/docker && test -x /usr/bin/sudo && test -S /run/docker.sock || {
  echo 'Expected the local Linux Docker CLI, sudo and /run/docker.sock.' >&2
  exit 2
}
root=$(pwd -P)
r="$root/runs/$run"
user="$(id -u):$(id -g)"
python3 -I -S -B lab.py claim "$run"
trap 'echo "Stopped. Preserve runs/$run and prepare a fresh ID." >&2' ERR

/usr/bin/sudo -k -- /usr/bin/docker --host=unix:///run/docker.sock --config="$r/docker-cli-gateway" \
  run --detach --rm --name "lt-$run-gateway" \
  --pull=never --network none --read-only --init \
  --user "$user" --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:rw,nosuid,nodev,mode=1777 \
  --mount "type=bind,src=$r/trusted,dst=/lab,readonly" \
  --mount "type=bind,src=$r/gateway,dst=/trusted" \
  --mount "type=bind,src=$r/ipc,dst=/ipc" \
  --mount "type=bind,src=$r/operator,dst=/operator,readonly" \
  --workdir /trusted -e HOME=/tmp -e NODE_OPTIONS=--no-node-snapshot \
  --entrypoint node \
  sha256:239af82b5092901ccf086942e1312a535faf6e329053ba653dad310eba119d19 \
  --import /lab/probe/observe.mjs /lab/source/gateway-run.mjs \
  | python3 -I -S -B lab.py started "$run" gateway

/usr/bin/sudo -- /usr/bin/docker --host=unix:///run/docker.sock --config="$r/docker-cli-gateway" \
  container inspect --format '{{.Id}} {{.Image}} {{.Name}} {{.Config.User}} {{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.State.Running}}' \
  "lt-$run-gateway" | python3 -I -S -B lab.py inspect "$run" gateway
python3 -I -S -B lab.py ready "$run"

/usr/bin/sudo -- /usr/bin/docker --host=unix:///run/docker.sock --config="$r/docker-cli-n8n" \
  run --detach --rm --name "lt-$run-n8n" \
  --pull=never --network none --read-only --init \
  --user "$user" --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:rw,nosuid,nodev,mode=1777 \
  --mount "type=bind,src=$r/client,dst=/client-code,readonly" \
  --mount "type=bind,src=$r/n8n,dst=/client" \
  --mount "type=bind,src=$r/ipc,dst=/ipc,readonly" \
  --mount "type=bind,src=$r/gateway/data/pilot-crm.sqlite,dst=/trusted/data/pilot-crm.sqlite,readonly" \
  --workdir /client -e HOME=/client/home -e N8N_USER_FOLDER=/client/profile \
  -e N8N_DIAGNOSTICS_ENABLED=false -e N8N_VERSION_NOTIFICATIONS_ENABLED=false \
  -e N8N_TEMPLATES_ENABLED=false -e N8N_COMMUNITY_PACKAGES_ENABLED=false \
  -e N8N_ENFORCE_SETTINGS_FILE_PERMISSIONS=true \
  -e EXECUTIONS_DATA_SAVE_ON_ERROR=all -e EXECUTIONS_DATA_SAVE_ON_SUCCESS=all \
  -e EXECUTIONS_DATA_SAVE_MANUAL_EXECUTIONS=true -e NODE_OPTIONS=--no-node-snapshot \
  --entrypoint /bin/sh \
  sha256:239af82b5092901ccf086942e1312a535faf6e329053ba653dad310eba119d19 -eu -c '
    umask 077
    n8n=$(readlink -f "$(command -v n8n)")
    test -f "$n8n"
    exec node /client-code/run.mjs "$n8n"
  ' | python3 -I -S -B lab.py started "$run" n8n

/usr/bin/sudo -- /usr/bin/docker --host=unix:///run/docker.sock --config="$r/docker-cli-n8n" \
  container inspect --format '{{.Id}} {{.Image}} {{.Name}} {{.Config.User}} {{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.State.Running}}' \
  "lt-$run-n8n" | python3 -I -S -B lab.py inspect "$run" n8n

python3 -I -S -B lab.py decide "$run"
for i in {1..15}; do
  [ ! -S "$r/ipc/gateway.sock" ] && break
  sleep 1
done
test ! -S "$r/ipc/gateway.sock"
python3 -I -S -B lab.py verify "$run"
echo "Completed $run. Independent human review pending."
