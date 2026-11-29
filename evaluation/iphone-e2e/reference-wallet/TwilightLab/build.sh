#!/bin/bash
# Adapted from Airplane Mode's isolated research-host build, see AirplaneMode-NOTICE.txt.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
build_dir="${1:?Pass a new absolute Twilight build directory}"
case "$build_dir" in /*) ;; *) echo 'Use an absolute build directory' >&2; exit 2;; esac
mkdir -m 700 "$build_dir"
if [[ -n "${TWILIGHT_PACKAGE_SEED:-}" ]]; then
  # Copy-on-write clones keep package resolution private to this build.
  mkdir -p "$build_dir/PackageCache"
  for directory in repositories artifacts; do
    if [[ -d "$TWILIGHT_PACKAGE_SEED/$directory" ]]; then
      cp -cR "$TWILIGHT_PACKAGE_SEED/$directory" "$build_dir/PackageCache/"
    fi
  done
fi
args=(-project "$root/EudiReferenceWallet.xcodeproj" -scheme 'EUDI Wallet Dev' -configuration 'Debug Dev'
      -destination 'generic/platform=iOS' -derivedDataPath "$build_dir/DerivedData"
      -clonedSourcePackagesDirPath "$build_dir/Packages" -packageCachePath "$build_dir/PackageCache"
      -skipPackageUpdates -onlyUsePackageVersionsFromResolvedFile -jobs 1)
signing=(CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO)
if [[ -n "${TWILIGHT_APPLE_TEAM:-}" ]]; then
  signing=("TWILIGHT_SIGNING_TEAM=$TWILIGHT_APPLE_TEAM")
fi
/usr/bin/nice -n 15 xcodebuild "${args[@]}" "${signing[@]}" build
