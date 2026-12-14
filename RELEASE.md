# 发布检查

本文件说明公开发布前必须满足的条件和验证方法。尚未满足的条件会让 `scripts/check-release.sh` 失败。

## 当前阻塞项

- 所有者尚未选择许可证，仓库根目录没有 `LICENSE`。在选定前不要添加或暗示任何许可证。
- `engine/data/mainland-ipv4.txt` 的来源与授权尚未确认，见 `engine/data/README.md`，其中的 `PROVENANCE_PENDING` 标记必须在确认后移除。
- 工作区存在未提交的改动，无法在干净检出中验证。
- 私下报告渠道需要在 `SECURITY.md` 中确认。
- 尚无经过所有者身份签名和公证的应用；`build.sh` 只做临时签名。

## 发布内容

- **源码发布**：从干净检出生成的源码归档，是首要交付物。
- **应用二进制**：只有在所有者用自己的开发者身份完成签名与公证后才对外提供，临时签名的构建仅用于本地测试。

## 发布前检查

1. 工作区干净（包括未跟踪且未忽略的文件）：

   ```sh
   git status --porcelain --untracked-files=all
   ```

2. 作者与提交者匿名，覆盖所有引用和对象：

   ```sh
   git log --all --format='%an <%ae>|%cn <%ce>' | sort -u
   git for-each-ref --format='%(refname) %(taggername) %(taggeremail)' refs/tags
   git fsck --full
   ```

   提交者必须只有 `ACE089 <149578538+ACE089@users.noreply.github.com>`。不要把旧历史合并进来。

3. 已跟踪文件中没有运行时数据（配置、节点快照、事件日志、会话令牌、密钥）：

   ```sh
   git ls-files
   ```

4. 在源码仓库的独立克隆（`git clone --no-local`，不是已打包的归档）中重复以上检查并运行测试：

   ```sh
   git clone --no-local . "$(mktemp -d)/claude-guard-check"
   ```

5. 构建只能在 ClaudeGuard 没有运行的机器或干净的 CI 上执行，产物位于 `dist/build.*/ClaudeGuard.app`。对产物检查本机路径（脚本不会输出匹配到的具体内容）：

   ```sh
   bash scripts/check-release.sh dist/build.*/ClaudeGuard.app/Contents/MacOS/ClaudeGuard
   ```

6. 计算校验值并记录版本、提交和架构。把 `ARTIFACT` 设为要发布的文件的路径（源码归档，或已签名的应用文件），每个发布文件各算一次：

   ```sh
   ARTIFACT=/path/to/the/file
   shasum -a 256 "$ARTIFACT"
   ```

7. 在没有开发环境的干净 Mac 上人工验证：安装、首次向导、保护模式失败即关闭、撤销宿主机改动、卸载与数据保留。

以上全部通过后，才可以发布。`bash scripts/check-release.sh` 会汇总它能自动检查的阻塞项并以非零状态退出。
