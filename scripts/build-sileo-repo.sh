#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${ROOT}/sileo-repo"

rm -rf "${OUT}"
mkdir -p "${OUT}/debs"

shopt -s nullglob
debs=("${ROOT}"/packages/*.deb)
if [[ ${#debs[@]} -eq 0 ]]; then
  echo "No .deb files in packages/" >&2
  exit 1
fi

cp "${debs[@]}" "${OUT}/debs/"
cp "${ROOT}/repo-assets/index.html" "${OUT}/index.html"
cp "${ROOT}/repo-assets/depiction.json" "${OUT}/depiction.json"
cp "${ROOT}/repo-assets/README.md" "${OUT}/README.md"
cp "${ROOT}/repo-assets/icon.png" "${OUT}/icon.png"
cp "${ROOT}/repo-assets/CydiaIcon.png" "${OUT}/CydiaIcon.png"

cd "${OUT}"
dpkg-scanpackages -m debs /dev/null > Packages
bzip2 -kf Packages
gzip -kf Packages

cat > Release <<EOF
Origin: Knighty
Label: Knighty
Suite: stable
Version: 1.0
Codename: ios
Architectures: iphoneos-arm64
Components: main
Description: First jailbreak hider for iOS 18 / Dopamine 3
EOF

echo "Sileo repo written to ${OUT}"
ls -la "${OUT}" "${OUT}/debs"
