# shellcheck shell=bash
# Source from BASH_ENV, a Claude SessionStart file, or an interactive profile.
# Re-select the owner every time, including when one harness starts another.
if [[ -n ${BASH_VERSION:-} && -n ${SISO_DISK_CHAIN_BASH_ENV:-} && -z ${_siso_chaining:-} &&
      $SISO_DISK_CHAIN_BASH_ENV == /* && -f $SISO_DISK_CHAIN_BASH_ENV &&
      ! $SISO_DISK_CHAIN_BASH_ENV -ef ${BASH_SOURCE[0]} && -r $SISO_DISK_CHAIN_BASH_ENV ]]; then
  _siso_chaining=1
  # shellcheck disable=SC1090
  . "$SISO_DISK_CHAIN_BASH_ENV"
  unset _siso_chaining
fi

_siso_safe_path() {
  local part=$1
  [[ $part == /* && /$part/ != */../* ]] || return 1
  while [[ -n $part ]]; do
    [[ ! -L $part ]] || return 1
    part=${part%/*}
  done
}

_siso_agent_env() {
  local hook=$1 owner=${SISO_DISK_AGENT:-} session key item record
  local tenant=${SISO_DISK_TENANT:-default} tool=${SISO_DISK_TOOLCHAIN:-default}
  local root=${SISO_DISK_ZONE_ROOT:-${XDG_STATE_HOME:-$HOME/.local/state}/siso-disk/zones}
  local workspace=${SISO_DISK_WORKSPACE:-$PWD}
  local claude=${CLAUDE_CODE_SESSION_ID:-} codex=${CODEX_THREAD_ID:-}
  local gemini=${GEMINI_SESSION_ID:-${ANTIGRAVITY_SESSION_ID:-}}
  case $owner in
    claude) session=$claude ;;
    codex) session=$codex ;;
    gemini|antigravity) session=$gemini ;;
    *)
      session=${SISO_DISK_SESSION_ID:-${claude:-${codex:-${gemini:-${T3_THREAD_ID:-}}}}}
      # Without a harness-specific setting, prefer the newly arrived ID.
      if [[ -n $codex && -n $claude && $claude == "${SISO_DISK_OWNER:-}" ]]; then session=$codex; fi ;;
  esac
  session=${session:-${SISO_DISK_SESSION_ID:-${T3_THREAD_ID:-shared}}}
  for key in "$session" "$tenant" "$tool"; do
    case $key in ''|.|..|*[!A-Za-z0-9._-]*) return 0 ;; esac
  done
  case $hook in /*) ;; *) hook=$PWD/$hook ;; esac
  local bin=${hook%/*}/bin
  if [[ -d $bin && ${PATH%%:*} != "$bin" ]]; then export PATH="$bin:$PATH"; fi
  [[ $workspace == /* ]] || return 0
  record=$root/$tenant/sessions/$session/layouts${workspace%/}/$tool.paths
  _siso_safe_path "$record" || return 0
  [[ ! -e $root || -O $root ]] || return 0
  [[ ! -e $record || -f $record ]] || return 0
  # Bash has no mkdir builtin. Only a new layout needs the policy and filesystem probe.
  if [[ ! -f $record || ${SISO_DISK_POLICY:-${XDG_CONFIG_HOME:-$HOME/.config}/siso-disk/policy.json} -nt $record ]]; then
    python3 -IB "${hook%/*}/../disk_os/zones.py" "$root" "$tenant" "$session" "$workspace" "$tool" || return 0
  fi
  [[ -f $record && -O $record && ! -L $record ]] || return 0
  local tmp cache pnpm uv cargo node
  {
    IFS= read -r tmp && IFS= read -r cache && IFS= read -r pnpm &&
    IFS= read -r uv && IFS= read -r cargo && IFS= read -r node
  } < "$record" || return 0
  for item in "$tmp" "$cache" "$pnpm" "$uv" "$cargo" "$node"; do
    _siso_safe_path "$item" && [[ -d $item && -O $item ]] || return 0
  done
  if [[ ${SISO_DISK_KEEP_ENV:-} == 1 ]]; then
    tmp=${TMPDIR-$tmp} cache=${XDG_CACHE_HOME-$cache} pnpm=${PNPM_STORE_DIR-$pnpm}
    uv=${UV_CACHE_DIR-$uv} cargo=${CARGO_TARGET_DIR-$cargo} node=${NODE_COMPILE_CACHE-$node}
  fi
  export TMPDIR="$tmp" XDG_CACHE_HOME="$cache" PNPM_STORE_DIR="$pnpm" UV_CACHE_DIR="$uv"
  export CARGO_TARGET_DIR="$cargo" NODE_COMPILE_CACHE="$node" SISO_DISK_OWNER="$session"
}

_siso_disk_wait() {
  local text="${BASH_EXECUTION_STRING:-${ZSH_EXECUTION_STRING:-}}" line=
  [ -n "$text" ] && [ -z "${SISO_DISK_JOB:-}" ] || return 0
  while IFS= read -r line; do
    line="${line:0:4000}"  # Bash takes seconds over a line of 200 KB.
    case $line in
      *ssh\ *|*limactl*|*mac-turn*) ;;  # The work happens on another machine.
      *node*\ --test*|*-m\ unittest*|*pytest*|*vitest*|*playwright\ test*|*siso-test*|*tsgo*|tsc|tsc[\ \;]*|*[/\ \']tsc|*[/\ \']tsc[\ \'\;\)\|]*|*run-tests*|*check-all*|\
      *yarn\ test*|*yarn\ build*|*bun\ test*|*make\ test*|*npm\ test*|*npm\ run\ build*|*npm\ run\ check*|*npm\ run\ test*|*npm\ run\ type*|*npm\ run\ verify*|*xcodebuild*|\
      *cargo\ build*|*cargo\ test*|*cargo\ check*|*cargo\ clippy*|*go\ test*|*go\ build*|\
      *siso.ts\ verify*|*siso.ts\ ship*|*siso.ts\ try*|*siso.ts\ check*|knip|knip\ *|*[/\ \']knip|*[/\ \']knip[\ \'\;\)\|]*|*ops/ci/check*|*ops/ci/pretest*|*bin/land|*bin/land[\ \'\;\)\|]*)
        # This line names the job: the next time, it claims what it took this time. Claude Code puts text around a command
        # that is new every time, and only what stands between counts. Never trim the whole text: bash 3.2 takes minutes.
        line="${line#*" && eval '"}"
        line="${line%" && pwd -P >|"*}"
        # Under `set -e` a gate that fails would end the command it stands in front of.
        printf '%s' "$line" | "${HOME:-}/.local/bin/siso-disk" wait --pid $$ --task-class - || :
        export SISO_DISK_JOB=$$  # Whatever this command starts has its place already.
        return 0 ;;
    esac
  done <<EOF
$text
EOF
}
if [[ -n ${CLAUDECODE:-}${CLAUDE_CODE_SESSION_ID:-}${CODEX_CI:-}${CODEX_THREAD_ID:-}${T3_THREAD_ID:-}${ANTIGRAVITY_AGENT:-}${GEMINI_CLI:-}${GEMINI_SESSION_ID:-} ||
      ${SISO_DISK_AGENT:-} =~ ^(1|claude|codex|gemini|antigravity)$ ]]; then
  if [[ ${SISO_DISK_ZONES:-0} == 1 ]]; then
    if [[ -n ${ZSH_VERSION:-} ]]; then
      # shellcheck disable=SC2296  # zsh source path
      _siso_agent_env "${(%):-%x}"
    else
      _siso_agent_env "${BASH_SOURCE[0]}"
    fi
  fi
  if [[ -n ${CLAUDECODE:-}${CODEX_THREAD_ID:-}${ANTIGRAVITY_AGENT:-} ]]; then _siso_disk_wait; fi
fi
unset -f _siso_disk_wait _siso_safe_path _siso_agent_env
