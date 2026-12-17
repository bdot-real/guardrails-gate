#!/usr/bin/env bash
# Fetch pinned, checksum-verified OPA and Gitleaks binaries into .tools/.
# Gitleaks here is for integration tests only. Submissions are scanned in the kit container.
set -euo pipefail
cd "$(dirname "$0")/.."
OPA_VERSION=1.23.3
GITLEAKS_VERSION=8.30.1 # same as code-audit-kit/toolbox/versions.lock

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)  opa=opa_darwin_arm64_static; opa_sha=25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1
                 gl=darwin_arm64; gl_sha=b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5 ;;
  Darwin-x86_64) opa=opa_darwin_amd64; opa_sha=dd9596c39197c7aed6d828c96e44dab7014897f0dc50de1cb2f9c62a7fb8198d
                 gl=darwin_x64; gl_sha=dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709 ;;
  Linux-x86_64)  opa=opa_linux_amd64_static; opa_sha=eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c
                 gl=linux_x64; gl_sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
  Linux-aarch64) opa=opa_linux_arm64_static; opa_sha=74ebcc877967025eefbf609436ae620470ddb6a504547d577b717c5610fc85c5
                 gl=linux_arm64; gl_sha=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;;
  *) echo "unsupported platform" >&2; exit 1 ;;
esac

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -sSfL -o "$tmp/opa" "https://github.com/open-policy-agent/opa/releases/download/v$OPA_VERSION/$opa"
curl -sSfL -o "$tmp/gl.tgz" "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_$gl.tar.gz"
printf '%s  %s\n%s  %s\n' "$opa_sha" "$tmp/opa" "$gl_sha" "$tmp/gl.tgz" | shasum -a 256 -c -
mkdir -p .tools
tar -xzf "$tmp/gl.tgz" -C "$tmp" gitleaks
install -m 755 "$tmp/opa" .tools/opa
install -m 755 "$tmp/gitleaks" .tools/gitleaks
