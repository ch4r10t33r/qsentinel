#!/usr/bin/env bash
# Build qsentinel from this checkout and deploy it on this machine, in one command:
#
#   scripts/deploy-local.sh              lint, type-check and test; install the qsentinel command;
#                                        build the qsentinel:local image; run the example with both
#   scripts/deploy-local.sh --quick      skip lint, type check and tests
#   scripts/deploy-local.sh --no-image   skip the container image
#
# The command is installed with uv into ~/.local/bin (replacing any earlier install), with the optional
# features in QSENTINEL_EXTRAS (default: llm,aws,azure,gcp). Needs uv; the image needs Docker running.
set -euo pipefail

quick=false image=true
for arg in "$@"; do
  case "$arg" in
    --quick) quick=true ;;
    --no-image) image=false ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg (see --help)" >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."
extras=${QSENTINEL_EXTRAS-llm,aws,azure,gcp}
version=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/qsentinel/__init__.py)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
step() { printf '\n==> %s\n' "$*"; }

command -v uv >/dev/null || { echo "uv is required: https://docs.astral.sh/uv/getting-started/installation/" >&2; exit 1; }

if ! $quick; then
  step "Checking (ruff, mypy, pytest)"
  uv sync -q
  uv run ruff check src tests
  uv run mypy
  uv run pytest -q
fi

step "Installing the qsentinel command ${version}${extras:+ with [$extras]}"
uv tool install -q --force --reinstall ".${extras:+[$extras]}"
bin="$(uv tool dir --bin)/qsentinel"
test "$("$bin" --version)" = "qsentinel $version"

step "Running the example engagement with $bin"
"$bin" run examples/engagement.yaml -o "$work/cli" >/dev/null
head -1 "$work/cli/report.md" | grep -q DRAFT

if $image; then
  if docker info >/dev/null 2>&1; then
    step "Building the image qsentinel:local (and qsentinel:$version)"
    docker build -q --build-arg EXTRAS="${extras:+[$extras]}" -t qsentinel:local -t "qsentinel:$version" . >/dev/null
    step "Running the example engagement in the image"
    mkdir -m 777 "$work/image"
    docker run --rm -v "$PWD/examples:/work/examples:ro" -v "$work/image:/work/out" \
      qsentinel:local run examples/engagement.yaml -o out/run >/dev/null
    head -1 "$work/image/run/report.md" | grep -q DRAFT
  else
    echo "Docker is not running: skipped the image (start Docker, or pass --no-image to silence this)." >&2
  fi
fi

step "Deployed qsentinel $version"
echo "  command: $bin"
case ":$PATH:" in *":$(dirname "$bin"):"*) ;; *) echo "  add $(dirname "$bin") to PATH, or run: uv tool update-shell" ;; esac
if $image && docker image inspect qsentinel:local >/dev/null 2>&1; then echo "  image:   qsentinel:local"; fi
echo "  try:     qsentinel run examples/engagement.yaml -o runs/example"
