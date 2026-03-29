#!/usr/bin/env zsh
# THUD — Terminal Homograph URL Defense
# Zsh shell hook — source this in your .zshrc
#
# Usage: Add to ~/.zshrc:
#   source /path/to/hooks/zsh_hook.sh
#
# Or append with:
#   echo 'source /path/to/hooks/zsh_hook.sh' >> ~/.zshrc

# Ensure thud is in PATH
if ! command -v thud &>/dev/null; then
    echo "[thud] Warning: 'thud' binary not found in PATH. Shell hooks inactive." >&2
    return 0 2>/dev/null || exit 0
fi

__thud_check() {
    local cmd="$*"
    thud check -- $cmd
    local exit_code=$?
    if [ $exit_code -ne 0 ]; then
        echo ""
        echo "\033[1;31m[thud] 🚫 Blocked suspicious URL in command.\033[0m"
        echo "\033[0;33m[thud] Run 'thud scan <url>' for details.\033[0m"
        echo ""
        return 1
    fi
    return 0
}

# Wrap curl
thud_curl() {
    if __thud_check curl "$@"; then
        command curl "$@"
    fi
}

# Wrap wget
thud_wget() {
    if __thud_check wget "$@"; then
        command wget "$@"
    fi
}

# Wrap git — only intercept 'clone'
thud_git() {
    if [ "$1" = "clone" ]; then
        if __thud_check git "$@"; then
            command git "$@"
        fi
    else
        command git "$@"
    fi
}

# Wrap pip — only intercept 'install'
thud_pip() {
    if [ "$1" = "install" ]; then
        if __thud_check pip "$@"; then
            command pip "$@"
        fi
    else
        command pip "$@"
    fi
}

# Wrap npm — only intercept 'install' / 'i'
thud_npm() {
    if [ "$1" = "install" ] || [ "$1" = "i" ]; then
        if __thud_check npm "$@"; then
            command npm "$@"
        fi
    else
        command npm "$@"
    fi
}

# Set aliases
alias curl='thud_curl'
alias wget='thud_wget'
alias git='thud_git'
alias pip='thud_pip'
alias npm='thud_npm'

echo "[thud] ✅ Shell hooks active. URLs will be scanned before execution."
