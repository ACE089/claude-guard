# 内置数据

## mainland-ipv4.txt

- 内容：大陆 IPv4 地址段（CIDR，每行一个），用于判断出口是否位于大陆。
- 路径：`engine/data/mainland-ipv4.txt`，`build.sh` 会把它复制进应用包。
- 当前文件的 SHA-256（已测量）：`1b7c2c74c475fd5732bb4eda9c5d82e2e99d7d62872f3ff7938550d752fb4849`
- 来源与授权：**未知**。本仓库没有记录这份数据的来源、生成方式和许可条款。
- 状态标记：`PROVENANCE_PENDING`（确认来源与授权后才可移除；`scripts/check-release.sh` 在标记存在时拒绝发布）。

### 更新或替换

1. 确定权威来源和授权条款，记录在本文件中（来源、获取日期、授权）。
2. 重新生成或替换数据，逐项核对 CIDR 的格式和覆盖范围，并与来源交叉验证。
3. 重新计算 SHA-256 并更新上面的摘要。
4. 移除 `PROVENANCE_PENDING` 标记，运行 `node --test tests/*.test.mjs`。

在来源与授权确认之前，不要分发包含该文件的版本，或改用来源明确的替代数据。

## 内置 Mihomo 内核

内核不随仓库提供。引擎只在用户触发时从 MetaCubeX/mihomo 的 `v1.19.33` 发布页下载对应架构的压缩包，并在解压前核对 `engine/mihomo-kernel.mjs` 中固定的 SHA-256（压缩资产的摘要，来自发布元数据）。这些摘要只用于完整性校验，不代表对内核许可证的任何说明。
