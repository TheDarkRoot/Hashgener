# Bash completion for Hashgener.
# Enable:  source completions/hashgener.bash
# Persist: copy to /etc/bash_completion.d/ (or ~/.local/share/bash-completion/completions/)

_hashgener() {
    local cur prev words cword
    _init_completion 2>/dev/null || {
        cur="${COMP_WORDS[COMP_CWORD]}"
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    }

    local commands="gen crack round-trip auto audit benchmark dashboard --help --version"
    local modes="fast standard deep"

    # First argument: subcommand
    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=( $(compgen -W "$commands" -- "$cur") )
        return 0
    fi

    case "$prev" in
        --mode) COMPREPLY=( $(compgen -W "$modes" -- "$cur") ); return 0 ;;
        --batch|--report|-w|--wordlist|-o|--output|-f|--file|--export-pot|--import-pot)
            COMPREPLY=( $(compgen -f -- "$cur") ); return 0 ;;
        --export-format)
            COMPREPLY=( $(compgen -W "hashcat john plain csv" -- "$cur") ); return 0 ;;
    esac

    local sub="${COMP_WORDS[1]}"
    case "$sub" in
        audit) COMPREPLY=( $(compgen -W "--type --batch --report --mode --online" -- "$cur") ) ;;
        crack) COMPREPLY=( $(compgen -W "-H -f -t -w --mode --rules --rules-file --mask --hybrid --combinator --stdin --session --restore --show --export-pot --import-pot --emit-hashcat --cap --extract --hashcat --json --csv -o -I -b --charset --min-len --max-len -q --no-online --no-remote --no-pot -i" -- "$cur") ) ;;
        gen)   COMPREPLY=( $(compgen -W "-s -f -a --batch --verify --json --csv -q --upper -I -o -i" -- "$cur") ) ;;
        round-trip|auto) COMPREPLY=( $(compgen -W "--mode" -- "$cur") ) ;;
        benchmark) COMPREPLY=( $(compgen -W "md5 sha1 sha256 sha512 bcrypt argon2 scrypt ntlm" -- "$cur") ) ;;
        *) COMPREPLY=( $(compgen -W "$commands" -- "$cur") ) ;;
    esac
}
complete -F _hashgener hashgener
complete -F _hashgener Hashgener.py
