#!/usr/bin/env sh
set -eu

REPO="hive-controls/ops-kit"
API_BASE="https://api.github.com/repos/${REPO}"
DL_BASE="https://github.com/${REPO}/releases/download"
RELEASES_URL="https://github.com/${REPO}/releases"

log() {
  printf '%s\n' "$*"
}

err() {
  printf 'opskit install: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "missing required command: $1"
  fi
}

detect_os() {
  os_raw="$(uname -s)"
  case "${os_raw}" in
    Darwin) printf 'darwin' ;;
    Linux) printf 'linux' ;;
    *) err "unsupported operating system: ${os_raw} (supported: darwin, linux; use install.ps1 on Windows)" ;;
  esac
}

detect_arch() {
  arch_raw="$(uname -m)"
  case "${arch_raw}" in
    x86_64|amd64) printf 'amd64' ;;
    arm64|aarch64) printf 'arm64' ;;
    *) err "unsupported architecture: ${arch_raw} (supported: amd64, arm64)" ;;
  esac
}

resolve_token() {
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    printf '%s' "${GITHUB_TOKEN}"
    return 0
  fi
  if [ -n "${GH_TOKEN:-}" ]; then
    printf '%s' "${GH_TOKEN}"
    return 0
  fi
  if command -v gh >/dev/null 2>&1; then
    gh auth token 2>/dev/null || true
    return 0
  fi
  return 0
}

curl_request() {
  url="$1"
  token="$2"
  accept="$3"
  dest="${4:-}"

  if [ -n "${token}" ]; then
    if [ -n "${dest}" ]; then
      printf '%s\n' "${token}" | tr -d '\r\n' | awk '{
        gsub(/\\/, "\\\\")
        gsub(/"/, "\\\"")
        printf "header = \"Authorization: Bearer %s\"\n", $0
        exit
      }' | curl -fsSL --proto '=https' --tlsv1.2 --max-redirs 5 \
        -K - \
        -H "Accept: ${accept}" \
        -H "User-Agent: opskit-installer" \
        -o "${dest}" \
        "${url}"
    else
      printf '%s\n' "${token}" | tr -d '\r\n' | awk '{
        gsub(/\\/, "\\\\")
        gsub(/"/, "\\\"")
        printf "header = \"Authorization: Bearer %s\"\n", $0
        exit
      }' | curl -fsSL --proto '=https' --tlsv1.2 --max-redirs 5 \
        -K - \
        -H "Accept: ${accept}" \
        -H "User-Agent: opskit-installer" \
        "${url}"
    fi
  else
    if [ -n "${dest}" ]; then
      curl -fsSL --proto '=https' --tlsv1.2 --max-redirs 5 \
        -H "Accept: ${accept}" \
        -H "User-Agent: opskit-installer" \
        -o "${dest}" \
        "${url}"
    else
      curl -fsSL --proto '=https' --tlsv1.2 --max-redirs 5 \
        -H "Accept: ${accept}" \
        -H "User-Agent: opskit-installer" \
        "${url}"
    fi
  fi
}

fetch_text() {
  curl_request "$1" "$2" "application/vnd.github+json"
}

download_file() {
  curl_request "$1" "$3" "$4" "$2"
}

validate_tag() {
  t="$1"
  case "${t}" in
    ""|*/*|*\\*|*..*) err "unsafe release tag: ${t}" ;;
  esac
  if [ "$(printf '%s' "${t}" | tr -d '[:cntrl:][:space:]')" != "${t}" ]; then
    err "unsafe release tag: ${t}"
  fi
}

extract_tag_from_json() {
  printf '%s' "$1" | tr '{},' '\n\n\n' | awk -F'"' '
    /"tag_name"[[:space:]]*:/ {
      for (i = 1; i < NF; i++) {
        if ($i == "tag_name") {
          print $(i + 2)
          exit
        }
      }
    }
  '
}

extract_asset_api_url() {
  json="$1"
  target_name="$2"
  printf '%s' "${json}" | tr '{},' '\n\n\n' | awk -F'"' -v target="${target_name}" '
    /"url"[[:space:]]*:[[:space:]]*"https:\/\/api\.github\.com\/repos\/[^"]+\/releases\/assets\/[0-9]+"/ {
      for (i = 1; i < NF; i++) {
        if ($i == "url") {
          last_asset_url = $(i + 2)
        }
      }
    }
    /"name"[[:space:]]*:/ {
      for (i = 1; i < NF; i++) {
        if ($i == "name" && $(i + 2) == target && last_asset_url != "") {
          print last_asset_url
          exit
        }
      }
      last_asset_url = ""
    }
  '
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
    return 0
  fi
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file}" | awk '{print $1}'
    return 0
  fi
  err "missing SHA-256 tool (install sha256sum or shasum)"
}

main() {
  need_cmd uname
  need_cmd curl
  need_cmd tar
  need_cmd mktemp
  need_cmd awk
  need_cmd tr

  goos="$(detect_os)"
  goarch="$(detect_arch)"
  install_dir="${OPSKIT_INSTALL_DIR:-${HOME}/.local/bin}"
  req_version="${OPSKIT_VERSION:-}"
  token="$(resolve_token)"

  tag=""
  release_json=""
  if [ -n "${req_version}" ]; then
    case "${req_version}" in
      v*) tag="${req_version}" ;;
      *) tag="v${req_version}" ;;
    esac
    validate_tag "${tag}"
    if [ -n "${token}" ]; then
      release_json="$(fetch_text "${API_BASE}/releases/tags/${tag}" "${token}")" || err "failed to fetch release metadata for ${tag}; check that the release exists: ${RELEASES_URL}"
    fi
  else
    release_json="$(fetch_text "${API_BASE}/releases/latest" "${token}")" || err "failed to fetch the latest release; no release may be published yet, or GitHub could not be reached (releases: ${RELEASES_URL}). Set OPSKIT_VERSION to a tag to install that version."
    tag="$(extract_tag_from_json "${release_json}")"
    [ -n "${tag}" ] || err "could not determine latest release tag"
    validate_tag "${tag}"
  fi

  ver="${tag#v}"
  validate_tag "${ver}"
  archive_name="opskit_${ver}_${goos}_${goarch}.tar.gz"

  tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/opskit-install.XXXXXX")"
  stage_bin=""
  trap 'rm -rf "${tmpdir}" "${stage_bin:-}"' EXIT INT TERM

  checksums_path="${tmpdir}/checksums.txt"
  archive_path="${tmpdir}/${archive_name}"
  extract_dir="${tmpdir}/extract"
  mkdir -p "${extract_dir}"

  if [ -n "${token}" ]; then
    checksums_url="$(extract_asset_api_url "${release_json}" "checksums.txt")"
    archive_url="$(extract_asset_api_url "${release_json}" "${archive_name}")"
    [ -n "${checksums_url}" ] || err "checksums.txt asset not found in release ${tag}"
    [ -n "${archive_url}" ] || err "archive asset ${archive_name} not found in release ${tag}"
    log "Downloading ${archive_name} and checksums.txt (${tag}) via authenticated GitHub API..."
    download_file "${checksums_url}" "${checksums_path}" "${token}" "application/octet-stream" || err "failed to download checksums.txt for ${tag}; check that the release exists: ${RELEASES_URL}"
    download_file "${archive_url}" "${archive_path}" "${token}" "application/octet-stream" || err "failed to download ${archive_name} for ${tag}; check that the release exists: ${RELEASES_URL}"
  else
    checksums_url="${DL_BASE}/${tag}/checksums.txt"
    archive_url="${DL_BASE}/${tag}/${archive_name}"
    log "Downloading ${archive_name} and checksums.txt (${tag})..."
    download_file "${checksums_url}" "${checksums_path}" "" "application/octet-stream" || err "failed to download checksums.txt for ${tag}; check that the release exists: ${RELEASES_URL}"
    download_file "${archive_url}" "${archive_path}" "" "application/octet-stream" || err "failed to download ${archive_name} for ${tag}; check that the release exists: ${RELEASES_URL}"
  fi

  expected_sha="$(awk -v f="${archive_name}" '
    {
      name = $2
      sub(/^\*/, "", name)
      if (name == f) {
        print tolower($1)
        exit
      }
    }
  ' "${checksums_path}")"
  [ -n "${expected_sha}" ] || err "no checksum entry found for ${archive_name} in checksums.txt"

  actual_sha="$(sha256_file "${archive_path}" | tr '[:upper:]' '[:lower:]')"
  if [ "${actual_sha}" != "${expected_sha}" ]; then
    err "SHA-256 verification failed for ${archive_name}: expected ${expected_sha}, got ${actual_sha}"
  fi
  log "Verified SHA-256 for ${archive_name}."

  tar -xzf "${archive_path}" -C "${extract_dir}" opskit || err "failed to extract opskit from ${archive_name}"
  extracted_bin="${extract_dir}/opskit"
  if [ ! -f "${extracted_bin}" ] || [ -L "${extracted_bin}" ]; then
    err "extracted opskit is missing or not a regular file"
  fi

  mkdir -p "${install_dir}"
  stage_bin="${install_dir}/.opskit.tmp.$$"
  cp "${extracted_bin}" "${stage_bin}"
  chmod 0755 "${stage_bin}"
  mv -f "${stage_bin}" "${install_dir}/opskit"

  "${install_dir}/opskit" version || err "installed binary failed version check"
  log "Installed opskit (${tag}) to ${install_dir}/opskit"

  case ":${PATH:-}:" in
    *":${install_dir}:"*) ;;
    *)
      log ""
      log "Note: ${install_dir} is not in your PATH. For this terminal only:"
      log "  export PATH=\"${install_dir}:\$PATH\""
      log "To keep it for new terminals, run the line for your shell once, then open a new terminal."
      log "zsh:"
      log "  echo 'export PATH=\"${install_dir}:\$PATH\"' >> ~/.zshrc"
      log "bash (use ~/.bash_profile instead of ~/.bashrc on macOS):"
      log "  echo 'export PATH=\"${install_dir}:\$PATH\"' >> ~/.bashrc"
      ;;
  esac
}

main "$@"
