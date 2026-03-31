# Minidump Stackwalk Viewer

基于 **Tauri 2** + **Vite** + **TypeScript** 的小工具：从资源管理器 **拖放** Chromium / Crashpad 生成的 **`*.dmp`**，自动调用本机的 **`minidump_stackwalk`** 并显示堆栈文本。

## 前置条件

- [Node.js](https://nodejs.org/)（建议 20+）
- [Rust](https://rustup.rs/)（Tauri 需要）
- 已与崩溃版本匹配的 **符号**（可选，但强烈建议）：通常指向 Chromium 的 `out/xxx`（内含 `.pdb` / breakpad `*.sym` 等，视你如何生成符号而定）

在 Chromium 源码树中编译 stackwalk 工具：

```bash
# 示例：与当前工程同一台机器上的 out 目录
autoninja -C out/Debug_64 minidump_stackwalk dump_syms
```

生成的 `minidump_stackwalk.exe`（Windows）路径填到界面里的第一项。

## 开发运行

```bash
cd minidump_stackwalk_viewer
npm install
npm run tauri dev
```

## 打包（可选）

若需安装包，在 `src-tauri/tauri.conf.json` 里把 `"bundle": { "active": false }` 改为 `true`，并准备图标后执行：

```bash
npm run tauri build
```

## 使用说明

1. **minidump_stackwalk**：选择 `minidump_stackwalk` 可执行文件（必填）。
2. **符号目录**（可选）：作为第二个参数传给 `minidump_stackwalk`（与官方文档一致，一般为符号根目录）。
3. **拖放**：从 Windows 资源管理器把 `.dmp` 拖进窗口（依赖 Tauri `dragDropEnabled`）。
4. 点击 **分析当前文件**，输出区显示 stdout/stderr。

命令行等价形式：

```text
minidump_stackwalk.exe path\to\crash.dmp [symbols_directory]
```

## 许可

BSD-3-Clause（示例项目，可按需修改）。
