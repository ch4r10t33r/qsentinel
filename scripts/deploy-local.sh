#!/usr/bin/env bash
# Build qsentinel from this checkout and deploy it on this machine, in one command:
#
#   scripts/deploy-local.sh              lint, type-check and test; install the qsentinel command;
#                                        build the qsentinel:local image; run the example with both
#   scripts/deploy-local.sh --quick      skip lint, type check and tests
#   scripts/deploy-local.sh --no-image   skip the container image
#
# The command is installed with uv into ~/.local/bin (replacing any earlier install), with the optional
# features in QSENTINEL_EXTRAS (default: llm,aws,azure,gcp). Installs what it needs and finds missing:
# uv, from Astral's official installer, and through uv a suitable Python. The image needs Docker running;
# without it the image is skipped with a note on getting Docker.
set -euo pipefail

quick=false image=true
for arg in "$@"; do
  case "$arg" in
    --quick) quick=true ;;
    --no-image) image=false ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg (see --help)" >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."
extras=${QSENTINEL_EXTRAS-llm,aws,azure,gcp}
version=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/qsentinel/__init__.py)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
step() { printf '\n==> %s\n' "$*"; }

# uv: use one already installed (it may not be on PATH yet in this shell), else install it.
caller_path=$PATH
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
if ! command -v uv >/dev/null; then
  step "Installing uv (https://docs.astral.sh/uv)"
  if command -v curl >/dev/null; then curl -LsSf https://astral.sh/uv/install.sh | sh
  elif command -v wget >/dev/null; then wget -qO- https://astral.sh/uv/install.sh | sh
  else echo "Neither curl nor wget is installed; install one of them, or uv itself, and re-run." >&2; exit 1
  fi
  command -v uv >/dev/null || { echo "uv was installed but is not on PATH; open a new shell and re-run." >&2; exit 1; }
fi

# Python: uv fetches a suitable one if this machine has none (pyproject.toml sets the minimum).
step "Making sure a Python for qsentinel is available"
uv python find "$(sed -n 's/^requires-python = "\(.*\)"/\1/p' pyproject.toml)" >/dev/null 2>&1 \
  || uv python install "$(sed -n 's/^requires-python = ">=\([0-9.]*\)"/\1/p' pyproject.toml)"

# Semgrep: the semgrep collector's engine, which its tests need too, at the version the image pins.
semgrep_version=$(sed -n 's/^ARG SEMGREP_VERSION=//p' Dockerfile)
if ! command -v semgrep >/dev/null; then
  step "Installing Semgrep $semgrep_version"
  uv tool install -q "semgrep==$semgrep_version"
elif [ "$(semgrep --version 2>/dev/null)" != "$semgrep_version" ]; then
  echo "Note: semgrep $(semgrep --version 2>/dev/null) is installed; qsentinel is tested with $semgrep_version." >&2
fi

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
    if command -v docker >/dev/null; then
      echo "Docker is installed but not running: skipped the image. Start Docker and re-run, or pass --no-image." >&2
    else
      echo "Docker is not installed: skipped the image. Get it from https://docs.docker.com/get-docker/" \
        "and re-run, or pass --no-image." >&2
    fi
  fi
fi

step "Deployed qsentinel $version"
echo "  command: $bin"
case ":$caller_path:" in *":$(dirname "$bin"):"*) ;; *) echo "  open a new shell, or add $(dirname "$bin") to PATH (uv tool update-shell does it)" ;; esac
if $image && docker image inspect qsentinel:local >/dev/null 2>&1; then echo "  image:   qsentinel:local"; fi
echo "  try:     qsentinel run examples/engagement.yaml -o runs/example"
