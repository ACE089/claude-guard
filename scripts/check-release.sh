#!/usr/bin/env bash
# Read-only release gate: prints every blocker it finds and exits non-zero if there is any.
# Usage: bash scripts/check-release.sh [path/to/built/binary]
# Optional env: RELEASE_FORBIDDEN_FILE=/path/to/local-keywords.txt (one literal per line)
set -euo pipefail

cd "$(dirname "$0")/.."

EXPECTED_IDENTITY='ACE089 <149578538+ACE089@users.noreply.github.com>'
SENSITIVE_PATH_RE='(^|/)(config\.json|config[^/]*\.ya?ml|nodes\.json|events\.json|session\.token|profiles\.json|applied\.json|host-settings\.json|settings\.local\.json|Script\.js|clash-verge\.yaml|verge\.yaml|\.env(\..*)?)$|\.(pem|p12|key|token|pid|sock|log)$|(^|/)(isolated-core|kernel|browser-profile|launchers)/'
PRIVATE_KEY_RE='^[[:space:]]*-----BEGIN [A-Z0-9 ]*PRIVATE [K]EY-----[[:space:]]*$'

blockers=()
block() { blockers+=("$1"); }

if [ -n "$(git status --porcelain --untracked-files=all)" ]; then
  block "工作区不干净（含未跟踪且未忽略的文件），请先提交或清理后在干净检出中检查"
fi

licensed=false
for file in LICENSE LICENSE.md LICENSE.txt COPYING; do
  if [[ -s "$file" ]] && git ls-files --error-unmatch -- "$file" >/dev/null 2>&1; then
    licensed=true
    break
  fi
done
if [[ $licensed != true ]]; then
  block "缺少已跟踪且非空的 LICENSE：许可证需由所有者选定后添加"
fi

sensitive=$(git ls-files | grep -E "$SENSITIVE_PATH_RE" | grep -v '\.env\.example$' || true)
if [ -n "$sensitive" ]; then
  block "已跟踪的文件中含运行时或敏感文件（$(printf '%s\n' "$sensitive" | wc -l | tr -d ' ') 个，用 git ls-files 查看）"
fi

if git rev-parse --verify HEAD >/dev/null 2>&1; then
  identities=$( { git log --all --format='%an <%ae>%n%cn <%ce>'; git for-each-ref --format='%(taggername) %(taggeremail)' refs/tags; } | grep -v '^ *$' | sort -u || true)
  if [ -n "$(printf '%s\n' "$identities" | grep -vxF "$EXPECTED_IDENTITY" | grep -v '^$' || true)" ]; then
    block "历史中存在不是 ${EXPECTED_IDENTITY} 的作者、提交者或标签作者"
  fi

  hist_sensitive=$(git log --all --pretty=format: --name-only | grep -v '^$' | sort -u | grep -E "$SENSITIVE_PATH_RE" | grep -v '\.env\.example$' || true)
  if [ -n "$hist_sensitive" ]; then
    hist_sample=$(printf '%s\n' "$hist_sensitive" | head -n 5 | awk 'NR>1{printf ", "} {printf "%s",$0}')
    block "可达提交历史中曾包含运行时或敏感文件（$(printf '%s\n' "$hist_sensitive" | wc -l | tr -d ' ') 个，例如：${hist_sample}）"
  fi

  commits=()
  while IFS= read -r rev; do
    [ -n "$rev" ] && commits+=("$rev")
  done < <(git rev-list --all)

  if [ "${#commits[@]}" -gt 0 ]; then
    for label in HOME PWD; do
      value=${!label:-}
      if [ "${#value}" -ge 4 ]; then
        hits=$(git grep -I -F -l -- "$value" "${commits[@]}" 2>/dev/null || true)
        if [ -n "$hits" ]; then
          hit_sample=$(printf '%s\n' "$hits" | head -n 5 | awk 'NR>1{printf ", "} {printf "%s",$0}')
          block "可达历史文本中包含本机路径（来自 ${label}，命中 $(printf '%s\n' "$hits" | wc -l | tr -d ' ') 处，例如：${hit_sample}）"
        fi
      fi
    done

    key_hits=$(git grep -I -E -l -- "$PRIVATE_KEY_RE" "${commits[@]}" 2>/dev/null || true)
    if [ -n "$key_hits" ]; then
      key_sample=$(printf '%s\n' "$key_hits" | head -n 5 | awk 'NR>1{printf ", "} {printf "%s",$0}')
      block "可达历史文本中疑似包含私钥块（命中 $(printf '%s\n' "$key_hits" | wc -l | tr -d ' ') 处，例如：${key_sample}）"
    fi

    if [ -n "${RELEASE_FORBIDDEN_FILE:-}" ]; then
      if [ ! -f "$RELEASE_FORBIDDEN_FILE" ] || [ ! -r "$RELEASE_FORBIDDEN_FILE" ]; then
        block "无法读取 RELEASE_FORBIDDEN_FILE 指定的敏感词表文件"
      else
        while IFS= read -r term || [ -n "$term" ]; do
          term=$(printf '%s' "$term" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
          [ -z "$term" ] && continue
          case "$term" in \#*) continue ;; esac
          term_hits=$(git grep -I -F -i -l -- "$term" "${commits[@]}" 2>/dev/null || true)
          if [ -n "$term_hits" ]; then
            term_sample=$(printf '%s\n' "$term_hits" | head -n 5 | awk 'NR>1{printf ", "} {printf "%s",$0}')
            block "可达历史文本命中本地敏感词表（命中 $(printf '%s\n' "$term_hits" | wc -l | tr -d ' ') 处，例如：${term_sample}）"
            break
          fi
        done < "$RELEASE_FORBIDDEN_FILE"
      fi
    fi
  fi
else
  block "仓库还没有提交，无法检查作者与提交者"
fi

if ! git fsck --full >/dev/null 2>&1; then
  block "git fsck --full 报告对象损坏或缺失"
fi

if [[ ! -s engine/data/README.md || ! -s engine/data/mainland-ipv4.txt ]] || grep -q PROVENANCE_PENDING engine/data/README.md; then
  block "engine/data 的来源说明缺失，或仍标记 PROVENANCE_PENDING：mainland-ipv4.txt 的来源与授权未确认"
fi

if [ "$#" -gt 0 ]; then
  artifact=$1
  if [ ! -f "$artifact" ] || [ ! -r "$artifact" ]; then
    block "无法读取要扫描的文件：参数必须是已存在的可读文件"
  else
    for label in HOME PWD TMPDIR; do
      value=${!label:-}
      if [ "${#value}" -ge 4 ] && grep -aFq -- "$value" "$artifact"; then
        block "产物中包含本机路径（来自 ${label}）"
      fi
    done
  fi
fi

if [ "${#blockers[@]}" -gt 0 ]; then
  echo "发布被阻止，共 ${#blockers[@]} 项：" >&2
  for item in "${blockers[@]}"; do
    echo " - $item" >&2
  done
  exit 1
fi
echo "发布检查通过"
