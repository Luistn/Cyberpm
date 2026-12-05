#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIGURAR_PATH=0
if [[ ${1:-} == --configurar-path ]]; then
  CONFIGURAR_PATH=1
  shift
fi
if (( $# )); then
  printf '%s\n' 'Uso: bash instalar.sh [--configurar-path]' >&2
  exit 2
fi
command -v python3 >/dev/null || { echo 'Python 3 não encontrado'; exit 1; }
if ! python3 -c 'import tkinter' 2>/dev/null; then
  printf '%s\n' 'python3-tk ausente. Instale com: sudo apt install -y python3-tk' >&2
  exit 1
fi
command -v bash >/dev/null || { echo 'Bash não encontrado'; exit 1; }
chmod +x "$DIR/cyberpm" "$DIR/cyberpm.sh"
mkdir -p "$HOME/.local/bin"
LINK="$HOME/.local/bin/cyberpm"
if [[ -e "$LINK" && ! -L "$LINK" ]]; then
  printf 'O caminho %s já existe. Mova esse arquivo antes de instalar o atalho.\n' "$LINK" >&2
  exit 1
fi
ln -sfnT "$DIR/cyberpm" "$LINK"
# Remove only the former symlink owned by this exact installation.
OLD_LINK="$HOME/.local/bin/cyberops"
if [[ -L "$OLD_LINK" && "$(readlink "$OLD_LINK")" == "$DIR/cyberops" ]]; then
  rm -- "$OLD_LINK"
fi
if command -v git >/dev/null && [[ -d "$DIR/.git" ]]; then
  OLD_REMOTE=$(git -C "$DIR" remote get-url origin 2>/dev/null || true)
  case "$OLD_REMOTE" in
    https://github.com/Luistn/Pentest-cyberops|https://github.com/Luistn/Pentest-cyberops.git)
      git -C "$DIR" remote set-url origin https://github.com/Luistn/Cyberpm.git;;
    git@github.com:Luistn/Pentest-cyberops|git@github.com:Luistn/Pentest-cyberops.git)
      git -C "$DIR" remote set-url origin git@github.com:Luistn/Cyberpm.git;;
  esac
fi
if (( CONFIGURAR_PATH )); then
  login_shell="${SHELL:-}"
  case "${login_shell##*/}" in
    zsh) PROFILE="${ZDOTDIR:-$HOME}/.zshrc" ;;
    bash) PROFILE="$HOME/.bashrc" ;;
    *) PROFILE="$HOME/.profile" ;;
  esac
  MARKER='# CyberPM: atalho local'
  if ! grep -Fxq "$MARKER" "$PROFILE" 2>/dev/null; then
    printf '\n%s\n%s\n' "$MARKER" 'case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac' >> "$PROFILE"
  fi
  printf 'Atalho configurado em %s. Abra um novo terminal.\n' "$PROFILE"
fi
DISPLAY_VERSION=$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); from update_checker import display_version; print(display_version(sys.argv[1]))' "$DIR")
echo "Cyberpm $DISPLAY_VERSION instalado (release $(cat "$DIR/VERSION"))."
echo 'Execute: cyberpm'
if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
  echo 'Adicione ao PATH: export PATH="$HOME/.local/bin:$PATH"'
fi
