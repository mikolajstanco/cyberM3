#!/usr/bin/env bash
# Scenariusz pokazu: wprowadzenie podatności i reakcja pipeline na wykryty problem.
#
# Użycie: scripts/demo.sh <polecenie>
#   inject   nakłada demo/vulnerable.patch (SQLi, XSS, command injection, sekret w kodzie,
#            debug, podatne zależności, kontener jako root, brak nagłówków bezpieczeństwa).
#            W repozytorium git: tworzy gałąź demo/podatnosci i commit.
#   fix      cofa łatkę (poprawka bezpieczeństwa); w repozytorium git: commit.
#   status   pokazuje, czy łatka jest nałożona.
#
# Nazwę gałęzi można zmienić zmienną DEMO_BRANCH.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PATCH="demo/vulnerable.patch"
BRANCH="${DEMO_BRANCH:-demo/podatnosci}"
cd "$ROOT"

err() { printf '\033[1;31m[BŁĄD] %s\033[0m\n' "$*" >&2; }
ok() { printf '\033[1;32m%s\033[0m\n' "$*"; }

is_applied() { git apply --reverse --check "$PATCH" >/dev/null 2>&1; }
can_apply() { git apply --check "$PATCH" >/dev/null 2>&1; }
in_repo() { [ "$(git rev-parse --show-toplevel 2>/dev/null)" = "$ROOT" ]; }
patched_files() { git apply --numstat "$PATCH" | awk '{print $3}'; }
repo_url() { git remote get-url origin 2>/dev/null | sed -E 's#^git@github\.com:#https://github.com/#; s#//[^@/]*@#//#; s#\.git$##'; }

require_clean_tree() {
  if ! git diff --quiet || ! git diff --cached --quiet; then
    err "Masz niezatwierdzone zmiany – zatwierdź je lub odłóż (git stash) przed pokazem."
    exit 1
  fi
}

inject() {
  if is_applied; then
    ok "Łatka jest już nałożona – kod jest w wersji podatnej."
    return 0
  fi
  if ! can_apply; then
    err "Łatka nie pasuje do bieżącego kodu. Wygeneruj ją ponownie (README, sekcja Scenariusz demo)."
    exit 1
  fi
  if in_repo; then
    require_clean_tree
    git switch -c "$BRANCH"
    git apply "$PATCH"
    # shellcheck disable=SC2046
    git add -- $(patched_files)
    git commit -q -m "feat: nowa wersja wyszukiwarki i diagnostyki sieci (demo: kod celowo podatny)"
    ok "Utworzono gałąź $BRANCH z podatnym kodem."
    cat <<EOF

Następne kroki pokazu:
  git push -u origin $BRANCH
  PR: $(repo_url)/compare/main...$BRANCH?expand=1  ->  Create pull request
Pipeline powinien zakończyć się na czerwono (security gate: ZABLOKOWANO),
a w PR pojawi się komentarz z listą wykrytych problemów.
Poprawka (dopiero po czerwonym wyniku): scripts/demo.sh fix && git push
EOF
  else
    git apply "$PATCH"
    ok "Nałożono łatkę w katalogu roboczym (bez gita). Skan lokalny: scripts/scan.sh all"
  fi
}

fix() {
  if ! is_applied; then
    ok "Łatka nie jest nałożona – kod jest w wersji poprawionej."
    return 0
  fi
  git apply --reverse "$PATCH"
  if in_repo; then
    # shellcheck disable=SC2046
    git add -- $(patched_files)
    git commit -q -m "fix(security): zapytania parametryzowane, escapowanie, walidacja IP, bez powłoki, sekret z env, aktualne zależności, kontener bez roota, nagłówki bezpieczeństwa"
    ok "Zatwierdzono poprawkę na gałęzi $(git branch --show-current). Wypchnij ją: git push"
  else
    ok "Przywrócono wersję poprawioną w katalogu roboczym."
  fi
}

status() {
  if is_applied; then
    echo "Stan: PODATNY (łatka demo/vulnerable.patch nałożona)"
  elif can_apply; then
    echo "Stan: POPRAWIONY (łatka nie jest nałożona)"
  else
    echo "Stan: NIEZNANY (kod różni się od obu wersji – łatka wymaga odświeżenia)"
  fi
}

case "${1:-}" in
  inject | fix | status) "$1" ;;
  *)
    sed -n '2,12p' "$0"
    exit 2
    ;;
esac
