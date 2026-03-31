use std::path::{Path, PathBuf};
use std::process::Command;

use breakpad_symbols::{Module, SimpleSymbolSupplier, Symbolizer};
use minidump::Minidump;
use minidump_processor::{
    process_minidump, process_minidump_with_options, ProcessState, ProcessorOptions,
};
use minidump_unwind::CallStackInfo;
use serde::Deserialize;
use tauri::Manager;

fn symbol_search_paths(symbols_path: Option<&str>) -> Vec<PathBuf> {
    let Some(raw) = symbols_path else {
        return Vec::new();
    };
    raw.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

async fn analyze_embedded(dump_path: &Path, symbols_path: Option<&str>) -> Result<String, String> {
    let mut dump =
        Minidump::read_path(dump_path).map_err(|e| format!("无法读取 minidump: {e}"))?;
    let paths = symbol_search_paths(symbols_path);
    let supplier = SimpleSymbolSupplier::new(paths);
    let symbolizer = Symbolizer::new(supplier);
    let state = process_minidump(&mut dump, &symbolizer)
        .await
        .map_err(|e| format!("处理 minidump 失败: {e}"))?;
    let mut buf = Vec::new();
    state
        .print(&mut buf)
        .map_err(|e| format!("格式化报告失败: {e}"))?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn module_leaf(m: &minidump::MinidumpModule) -> String {
    let p = m.code_file();
    Path::new(p.as_ref())
        .file_name()
        .and_then(|s| s.to_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| p.into_owned())
}

/// 在标准 `print()` 之后追加每帧的 instruction / resume / trust，便于对照 minidump-unwind 的 walking 结果。
fn format_unwind_frame_details(state: &ProcessState) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (ti, stack) in state.threads.iter().enumerate() {
        if stack.info == CallStackInfo::DumpThreadSkipped {
            continue;
        }
        let _ = writeln!(
            out,
            "\n--- 线程 {ti} {} (tid {}) {:?} ---",
            stack.thread_name.as_deref().unwrap_or(""),
            stack.thread_id,
            stack.info
        );
        if stack.frames.is_empty() {
            let _ = writeln!(out, "  (无栈帧)");
            continue;
        }
        for (fi, frame) in stack.frames.iter().enumerate() {
            let mod_sym = frame.module.as_ref().map(module_leaf).unwrap_or_default();
            let func = frame
                .function_name
                .as_deref()
                .unwrap_or("(无符号名)");
            let line = match (&frame.source_file_name, &frame.source_line) {
                (Some(f), Some(l)) => format!(
                    " {}:{}",
                    Path::new(f.as_str())
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(f.as_str()),
                    l
                ),
                _ => String::new(),
            };
            let _ = writeln!(
                out,
                "  #{fi} ip={:#018x} resume={:#018x} trust={} ({}) | {mod_sym}!{func}{line}",
                frame.instruction,
                frame.resume_address,
                frame.trust.as_str(),
                frame.trust.description(),
            );
            if !frame.inlines.is_empty() {
                for (ii, inl) in frame.inlines.iter().enumerate() {
                    let file = inl
                        .source_file_name
                        .as_deref()
                        .and_then(|p| Path::new(p).file_name().and_then(|s| s.to_str()))
                        .unwrap_or("");
                    let line = inl
                        .source_line
                        .map(|l| format!(":{l}"))
                        .unwrap_or_default();
                    let _ = writeln!(
                        out,
                        "      inline[{ii}] {} {}{}",
                        inl.function_name, file, line
                    );
                }
            }
        }
    }
    out
}

async fn analyze_embedded_unwind_detailed(
    dump_path: &Path,
    symbols_path: Option<&str>,
) -> Result<String, String> {
    let mut dump =
        Minidump::read_path(dump_path).map_err(|e| format!("无法读取 minidump: {e}"))?;
    let paths = symbol_search_paths(symbols_path);
    let supplier = SimpleSymbolSupplier::new(paths);
    let symbolizer = Symbolizer::new(supplier);
    let options = ProcessorOptions::unstable_all();
    let state = process_minidump_with_options(&mut dump, &symbolizer, options)
        .await
        .map_err(|e| format!("处理 minidump 失败: {e}"))?;
    let mut buf = Vec::new();
    state
        .print(&mut buf)
        .map_err(|e| format!("格式化报告失败: {e}"))?;
    let mut report = String::from_utf8_lossy(&buf).into_owned();
    report.push_str(
        "\n\n======== minidump-unwind：帧详情（instruction / resume_address / trust）========\n",
    );
    report.push_str(
        "已启用 ProcessorOptions::unstable_all（含 x86 函数参数启发式恢复，其它架构无此项）。\n",
    );
    report.push_str(&format_unwind_frame_details(&state));
    Ok(report)
}

fn run_external_exe(
    stackwalk_path: &Path,
    dump_path: &str,
    symbols_path: Option<&str>,
) -> Result<String, String> {
    let mut cmd = Command::new(stackwalk_path);
    cmd.arg(dump_path);
    if let Some(sym) = symbols_path {
        let s = sym.trim();
        if !s.is_empty() {
            cmd.arg(s);
        }
    }

    let output = cmd
        .output()
        .map_err(|e| format!("无法启动外部 minidump_stackwalk: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut combined = stdout.into_owned();
    if !stderr.is_empty() {
        combined.push_str("\n--- stderr ---\n");
        combined.push_str(&stderr);
    }

    if !output.status.success() {
        let code = output
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".into());
        return Err(format!(
            "外部 minidump_stackwalk 退出码 {code}\n{combined}"
        ));
    }

    Ok(combined)
}

/// 默认使用内置的 Mozilla rust-minidump 处理器（人类可读输出与 minidump_stackwalk 同类）。
/// 若 `stackwalk_path` 为非空且指向存在的可执行文件，则改为调用该 breakpad 可执行文件。
#[tauri::command]
fn analyze_minidump(
    dump_path: String,
    stackwalk_path: Option<String>,
    symbols_path: Option<String>,
) -> Result<String, String> {
    let dump = Path::new(&dump_path);
    if !dump.is_file() {
        return Err(format!("dump 文件不存在: {}", dump_path));
    }

    let sym = symbols_path.as_deref();

    if let Some(ref sp) = stackwalk_path {
        let t = sp.trim();
        if !t.is_empty() {
            let exe = Path::new(t);
            if exe.is_file() {
                return run_external_exe(exe, &dump_path, sym);
            }
            return Err(format!(
                "外部 minidump_stackwalk 路径不是文件: {}",
                sp.trim()
            ));
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("无法创建异步运行时: {e}"))?;
    rt.block_on(analyze_embedded(dump, sym))
}

/// 仅使用内置 rust-minidump/minidump-unwind：`unstable_all` 选项 + 标准报告后附加每帧 ip/resume/trust 等详情（不调用外部 exe）。
#[tauri::command]
fn analyze_minidump_unwind_detailed(
    dump_path: String,
    symbols_path: Option<String>,
) -> Result<String, String> {
    let dump = Path::new(&dump_path);
    if !dump.is_file() {
        return Err(format!("dump 文件不存在: {}", dump_path));
    }
    let sym = symbols_path.as_deref();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("无法创建异步运行时: {e}"))?;
    rt.block_on(analyze_embedded_unwind_detailed(dump, sym))
}

// ---- rust-minidump GitHub Release 下载（官方预编译） ----

const GITHUB_RELEASES_LATEST: &str =
    "https://api.github.com/repos/rust-minidump/rust-minidump/releases/latest";

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

fn platform_release_asset_name() -> Result<&'static str, String> {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        return Ok("minidump-stackwalk-x86_64-pc-windows-msvc.zip");
    }
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Ok("minidump-stackwalk-x86_64-unknown-linux-gnu.tar.xz");
    }
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        return Ok("minidump-stackwalk-aarch64-apple-darwin.tar.xz");
    }
    if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        return Ok("minidump-stackwalk-x86_64-apple-darwin.tar.xz");
    }
    Err("当前平台暂无预编译包（需自行从 https://github.com/rust-minidump/rust-minidump/releases 下载）".into())
}

fn stackwalk_exe_leaf() -> &'static str {
    if cfg!(windows) {
        "minidump-stackwalk.exe"
    } else {
        "minidump-stackwalk"
    }
}

fn find_stackwalk_in_dir(root: &Path) -> Result<PathBuf, String> {
    let leaf = stackwalk_exe_leaf();
    fn walk(dir: &Path, leaf: &str) -> Option<PathBuf> {
        let entries = std::fs::read_dir(dir).ok()?;
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                if let Some(found) = walk(&p, leaf) {
                    return Some(found);
                }
            } else if p.file_name().and_then(|n| n.to_str()) == Some(leaf) {
                return Some(p);
            }
        }
        None
    }
    walk(root, leaf).ok_or_else(|| format!("解压后未找到 {leaf}"))
}

fn safe_extract_zip(bytes: &[u8], out: &Path) -> Result<(), String> {
    let reader = std::io::Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| format!("ZIP: {e}"))?;
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).map_err(|e| format!("ZIP 条目: {e}"))?;
        let Some(rel) = file.enclosed_name().as_deref().map(Path::to_path_buf) else {
            continue;
        };
        let outpath = out.join(rel);
        if file.is_dir() {
            std::fs::create_dir_all(&outpath).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(parent) = outpath.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut dst = std::fs::File::create(&outpath).map_err(|e| e.to_string())?;
        std::io::copy(&mut file, &mut dst).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_executable_bit(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = std::fs::metadata(path)
        .map_err(|e| e.to_string())?
        .permissions();
    perm.set_mode(0o755);
    std::fs::set_permissions(path, perm).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn set_executable_bit(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn extract_tar_xz_with_tar_cli(archive: &Path, out_dir: &Path) -> Result<(), String> {
    let st = Command::new("tar")
        .args(["-xJf"])
        .arg(archive)
        .arg("-C")
        .arg(out_dir)
        .status()
        .map_err(|e| {
            format!(
                "无法运行 tar（macOS/Linux 需系统自带 tar 以解压 .tar.xz）: {e}"
            )
        })?;
    if !st.success() {
        return Err("tar 解压失败（退出码非 0）".into());
    }
    Ok(())
}

/// 从 GitHub 拉取当前平台对应的 [rust-minidump](https://github.com/rust-minidump/rust-minidump) 预编译 `minidump-stackwalk`，
/// 解压到应用本地数据目录并返回可执行文件绝对路径。
#[tauri::command]
async fn download_minidump_stackwalk(app: tauri::AppHandle) -> Result<String, String> {
    let asset_name = platform_release_asset_name()?;
    let client = reqwest::Client::builder()
        .user_agent("minidump_stackwalk_viewer/0.1 (github release fetch)")
        .build()
        .map_err(|e| e.to_string())?;

    let release: GhRelease = client
        .get(GITHUB_RELEASES_LATEST)
        .send()
        .await
        .map_err(|e| format!("请求 GitHub API 失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("GitHub API 错误: {e}"))?
        .json()
        .await
        .map_err(|e| format!("解析 release JSON 失败: {e}"))?;

    let asset = release
        .assets
        .iter()
        .find(|a| a.name == asset_name)
        .ok_or_else(|| {
            format!(
                "release {} 中未找到资源文件 {asset_name}，请手动前往 \
                 https://github.com/rust-minidump/rust-minidump/releases 下载",
                release.tag_name
            )
        })?;

    let bytes = client
        .get(&asset.browser_download_url)
        .send()
        .await
        .map_err(|e| format!("下载失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("下载 HTTP 错误: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("读取下载内容失败: {e}"))?;

    let base = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?
        .join("bundled-minidump-stackwalk");

    if base.exists() {
        std::fs::remove_dir_all(&base).map_err(|e| format!("清理旧目录失败: {e}"))?;
    }
    std::fs::create_dir_all(&base).map_err(|e| format!("创建目录失败: {e}"))?;

    if asset_name.ends_with(".zip") {
        safe_extract_zip(&bytes, &base)?;
    } else if asset_name.ends_with(".tar.xz") {
        let arc_path = base.join("download.tar.xz");
        std::fs::write(&arc_path, &bytes).map_err(|e| e.to_string())?;
        extract_tar_xz_with_tar_cli(&arc_path, &base)?;
        std::fs::remove_file(&arc_path).map_err(|e| e.to_string())?;
    } else {
        return Err(format!("未知压缩格式: {asset_name}"));
    }

    let exe = find_stackwalk_in_dir(&base)?;
    set_executable_bit(&exe)?;

    Ok(exe.to_string_lossy().into_owned())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            analyze_minidump,
            analyze_minidump_unwind_detailed,
            download_minidump_stackwalk
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
