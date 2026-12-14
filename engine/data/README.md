# 内置数据

## mainland-ipv4.txt

- 内容：中国大陆 IPv4 地址段（CIDR，每行一个，共 6,204 条），用于本地离线判断出口是否位于大陆。
- 路径：`engine/data/mainland-ipv4.txt`，`build.sh` 会将本文件连同同目录的 `LICENSE` 一起复制进应用包。
- SHA-256（已逐字节核对）：`1b7c2c74c475fd5732bb4eda9c5d82e2e99d7d62872f3ff7938550d752fb4849`
- 来源：`https://github.com/Lee-xeo/Claude-Cage`（`internal/exitpolicy/data/mainland-ipv4.txt`，上游数据归属 `Copyright (c) 2017 Yifan Gao`）。
- 授权：**MIT License**（与本项目 GPL-3.0 兼容），完整授权文本与版权声明见同目录 [LICENSE](LICENSE)。

### 更新或替换

1. 确定权威来源和授权条款，记录在本文件中（来源、获取日期、授权），并同步更新或保留相应的许可证文件。
2. 重新生成或替换数据，逐项核对 CIDR 的格式和覆盖范围，并与来源交叉验证。
3. 重新计算 SHA-256 并更新上面的摘要。
4. 运行 `node --test tests/*.test.mjs` 与 `bash scripts/check-release.sh` 校验。

## 内置 Mihomo 内核

内核不随仓库提供。引擎只在用户触发时从 MetaCubeX/mihomo 的 `v1.19.33` 发布页下载对应架构的压缩包，并在解压前核对 `engine/mihomo-kernel.mjs` 中固定的 SHA-256（压缩资产的摘要，来自发布元数据）。这些摘要只用于完整性校验，不代表对内核许可证的任何说明。
