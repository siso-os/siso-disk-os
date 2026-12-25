# Read by an agent's shell before its command runs: zsh through ~/.zshenv, bash through BASH_ENV. A test run, a build or a
# type check waits here until the machine has room for it, 45 seconds at most. Nothing else waits, nor does a person's shell.
#
#   [[ -r ~/.local/share/siso-disk/hooks/agent-shell.sh ]] && . ~/.local/share/siso-disk/hooks/agent-shell.sh
#
# To switch it off, take that line away, or set SISO_DISK_JOB=1 for one command.
_siso_disk_wait() {
  local text="${BASH_EXECUTION_STRING:-${ZSH_EXECUTION_STRING:-}}" line=
  [ -n "$text" ] && [ -n "${CLAUDECODE:-}${CODEX_THREAD_ID:-}${ANTIGRAVITY_AGENT:-}" ] && [ -z "${SISO_DISK_JOB:-}" ] || return 0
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
_siso_disk_wait
unset -f _siso_disk_wait
