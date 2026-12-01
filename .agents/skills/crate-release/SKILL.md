---
name: crate-release
description: >
  把 Rust crate 发布到 crates.io，并同步 GitHub 的 tag 和 release。当用户说
  "发布到crates"、"把vX.Y.Z提交到crates"、"发版"、"发布新版本"、
  "发个release"、"publish to crates.io"时使用。适用于任何 Rust crate 仓库。
---

# Crate Release

发布到 crates.io 不可撤回（yank 只能藏不能删），所以流程固定为：
预检 → 提交 → 测试 → 发布 → 对齐 tag/release。每步过了完成标准再走下一步。

## 不变量（与环境无关，任何一步违反就停下）

1. **三方版本一致**：tag 指向的 commit 里的 Cargo.toml 版本 = 发布的版本号。
2. **token 不进 git**：token 文件被 `.gitignore` 覆盖，发布时工作树干净。
3. **版本未占用**：目标版本在 crates.io 上不存在（API 查询返回 404）。
4. **测试全绿**后才发布。

## Step 0 预检

- crate 名与目标版本：`grep -E '^(name|version)' Cargo.toml`。目标版本通常
  来自用户口中的 tag 号（v0.2.9 → 0.2.9）。
- 版本未占用：
  `curl -s -H 'User-Agent: pi-agent' https://crates.io/api/v1/crates/<name>/<version>`
  返回 404 才可发，200 则停下问用户。
- 记下目标 tag 现状：`git tag -l --format='%(refname:short) %(objectname:short)'`
  里有没有它、指向哪，Step 4 要用。

完成标准：版本号、占用状态、tag 指向三项都已确认。

## Step 1 版本与提交

- Cargo.toml 的 `version` 改成目标版本。
- `.gitignore` 覆盖仓库里实际存在的 token 文件（比如仓库根有 `crates.token`，就写
  `/crates.token`）。
- `git add Cargo.toml .gitignore && git commit -m "chore: release vX.Y.Z"`。

完成标准：`git status --short` 为空；`git show HEAD:Cargo.toml | grep ^version`
输出目标版本。

## Step 2 测试

- `cargo test --all-targets`。首次全量构建可能 vendored 编译 C 依赖
  （openssl 等），几分钟属正常。

完成标准：全部 test result: ok，退出码 0。

## Step 3 发布

认证与 registry **按环境探测，不预设**。先跑 dry-run（不需要 token），
遇到的两类报错按根因处置：

- `crates-io is replaced with non-remote-registry source`
  根因：cargo 配置（`~/.cargo/config.toml` 或仓库 `.cargo/config.toml`）把
  crates-io 源替换成了镜像（rsproxy、tuna 等都这么做），publish 拒绝写入
  被替换的源。处置：命令加 `--registry crates-io` 显式指向官方 registry；
  无镜像的机器加这个 flag 也无害。
- 401/403 认证失败
  根因：本机没有可用 token。按序探测：`~/.cargo/credentials.toml`（`cargo
  login` 的默认位置，存在则无需环境变量）→ 仓库根目录 token 文件（如
  `crates.token`）→ 问用户要。拿到后
  `CARGO_REGISTRY_TOKEN="$(tr -d '\r\n' < <file>)" cargo publish ...`。

命令：

- 演练：`cargo publish --dry-run --registry crates-io --allow-dirty`，只验证
  打包与构建。
- 正式：`CARGO_REGISTRY_TOKEN=... cargo publish --registry crates-io`。
  故意不带 `--allow-dirty`——cargo 拒绝 dirty tree 正是不变量 2 的硬闸门。

完成标准：输出含 `Published <name> <version>`；用 Step 0 的 API 查询返回 200。

## Step 4 tag 与 release 对齐

- `git push origin <发布分支>`。
- tag 必须指向 Step 1 的 release commit（不变量 1）：
  - 不存在：`git tag vX.Y.Z && git push origin vX.Y.Z`
  - 存在但指向 bump 之前的 commit（先建 tag 后补版本号的场景）：
    `git tag -f vX.Y.Z HEAD && git push --force origin vX.Y.Z`。刚建的 tag
    直接移；已推送多日的 tag 移动影响他人，先问用户。
- release：`gh release view vX.Y.Z`——已存在就确认 `isDraft=false`，正文保持
  原样；不存在则 `gh release create vX.Y.Z --generate-notes`。

完成标准：`git ls-remote origin refs/tags/vX.Y.Z refs/heads/<分支>` 都指向
release commit；`git show vX.Y.Z:Cargo.toml | grep ^version` 是目标版本；
release 非 draft。

## API 注意

- crates.io API 必须带 `User-Agent` 头，裸 curl 403。
- 发布后 registry 同步要几十秒，API 返回 200 即算成功，不必等可下载。
- manifest 警告（unused dependency 等）不阻塞发布，不用处理。
