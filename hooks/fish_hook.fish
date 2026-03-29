# THUD — Terminal Homograph URL Defense
# Fish shell hook — source this or place in ~/.config/fish/conf.d/thud.fish
#
# Usage:
#   cp hooks/fish_hook.fish ~/.config/fish/conf.d/thud.fish

if not command -q thud
    echo "[thud] Warning: 'thud' binary not found in PATH. Shell hooks inactive." >&2
    exit 0
end

function __thud_check
    set -l cmd $argv
    thud check -- $cmd
    set -l exit_code $status
    if test $exit_code -ne 0
        echo ""
        set_color red --bold
        echo "[thud] 🚫 Blocked suspicious URL in command."
        set_color yellow
        echo "[thud] Run 'thud scan <url>' for details."
        set_color normal
        echo ""
        return 1
    end
    return 0
end

function thud_curl --wraps curl
    if __thud_check curl $argv
        command curl $argv
    end
end

function thud_wget --wraps wget
    if __thud_check wget $argv
        command wget $argv
    end
end

function thud_git --wraps git
    if test "$argv[1]" = "clone"
        if __thud_check git $argv
            command git $argv
        end
    else
        command git $argv
    end
end

function thud_pip --wraps pip
    if test "$argv[1]" = "install"
        if __thud_check pip $argv
            command pip $argv
        end
    else
        command pip $argv
    end
end

function thud_npm --wraps npm
    if test "$argv[1]" = "install"; or test "$argv[1]" = "i"
        if __thud_check npm $argv
            command npm $argv
        end
    else
        command npm $argv
    end
end

alias curl 'thud_curl'
alias wget 'thud_wget'
alias git 'thud_git'
alias pip 'thud_pip'
alias npm 'thud_npm'

echo "[thud] ✅ Shell hooks active. URLs will be scanned before execution."
