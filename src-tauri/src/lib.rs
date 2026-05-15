use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::process::Command;

use breakpad_symbols::{breakpad_sym_lookup, SimpleSymbolSupplier, Symbolizer};
use minidump::{MmapMinidump, Minidump, MinidumpModule, MinidumpModuleList, Module};
use minidump_processor::{
    process_minidump, process_minidump_with_options, ProcessState, ProcessorOptions,
};
use minidump_unwind::{CallStackInfo, FrameTrust, StackFrame};
use serde::Deserialize;
use tauri::Manager;

/// 单次分析最多从 PDB 转出的 .sym 数量（避免全表模块卡顿）。
const MAX_PDB_TO_SYM_PER_RUN: usize = 96;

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

fn normalize_breakpad_id_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase()
}

fn collect_pdb_paths_under(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 14 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_pdb_paths_under(&p, depth + 1, out);
        } else if p.extension().is_some_and(|ex| ex.eq_ignore_ascii_case("pdb")) {
            out.push(p);
        }
    }
}

fn index_pdb_files_by_id_and_leaf(pdb_paths: &[PathBuf]) -> HashMap<(String, String), PathBuf> {
    let mut map = HashMap::new();
    for p in pdb_paths {
        let Some(leaf) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let leaf_l = leaf.to_ascii_lowercase();
        let Some(parent) = p.parent() else { continue };
        let Some(id_raw) = parent.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let id = normalize_breakpad_id_token(id_raw);
        if id.len() < 8 {
            continue;
        }
        map.insert((id.clone(), leaf_l.clone()), p.clone());
        // 符号服务器目录常为 32 位十六进制；Breakpad ID 可能多 1 位 age
        if id.len() > 32 {
            let pref32: String = id.chars().take(32).collect();
            map.entry((pref32, leaf_l)).or_insert_with(|| p.clone());
        }
    }
    map
}

/// 按 PDB 文件名（小写）分组，用于平铺目录或 ID 键不一致时的回退。
fn pdb_paths_by_leaf_name(pdb_paths: &[PathBuf]) -> HashMap<String, Vec<PathBuf>> {
    let mut m: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for p in pdb_paths {
        let Some(leaf) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        m.entry(leaf.to_ascii_lowercase())
            .or_default()
            .push(p.clone());
    }
    for v in m.values_mut() {
        v.sort();
        v.dedup();
    }
    m
}

fn breakpad_ids_compatible(expect_norm: &str, disk_norm: &str) -> bool {
    if expect_norm.is_empty() || disk_norm.is_empty() {
        return false;
    }
    if expect_norm == disk_norm {
        return true;
    }
    let n = expect_norm.len().min(disk_norm.len());
    if n < 32 {
        return false;
    }
    expect_norm.as_bytes()[..32] == disk_norm.as_bytes()[..32]
}

fn sym_file_exists_for_module(module: &MinidumpModule, roots: &[PathBuf]) -> bool {
    let Some(lookup) = breakpad_sym_lookup(module) else {
        return false;
    };
    roots
        .iter()
        .any(|r| r.join(&lookup.cache_rel).is_file())
}

fn candidate_pdb_paths_for_module(
    module: &MinidumpModule,
    user_roots: &[PathBuf],
    index: &HashMap<(String, String), PathBuf>,
    by_leaf: &HashMap<String, Vec<PathBuf>>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Some(lookup) = breakpad_sym_lookup(module) else {
        return out;
    };
    let bid = normalize_breakpad_id_token(&lookup.debug_id);
    let Some(debug_file) = module.debug_file() else {
        return out;
    };
    let Some(leaf) = Path::new(debug_file.as_ref())
        .file_name()
        .and_then(|s| s.to_str())
    else {
        return out;
    };
    let leaf_l = leaf.to_ascii_lowercase();

    if let Some(p) = index.get(&(bid.clone(), leaf_l.clone())) {
        out.push(p.clone());
    }
    if bid.len() > 32 {
        let pref: String = bid.chars().take(32).collect();
        if let Some(p) = index.get(&(pref, leaf_l.clone())) {
            out.push(p.clone());
        }
    }

    for root in user_roots {
        let id_upper = bid.to_ascii_uppercase();
        let tries = [
            lookup.debug_id.as_str(),
            bid.as_str(),
            id_upper.as_str(),
        ];
        for id_try in tries {
            let p = root.join(leaf).join(id_try).join(leaf);
            if p.is_file() {
                out.push(p);
                break;
            }
        }
    }

    for ((idx_id, idx_leaf), p) in index.iter() {
        if idx_leaf != &leaf_l {
            continue;
        }
        if breakpad_ids_compatible(&bid, idx_id) {
            out.push(p.clone());
        }
    }

    if let Some(paths) = by_leaf.get(&leaf_l) {
        match paths.as_slice() {
            [only] => out.push(only.clone()),
            many if !many.is_empty() && out.is_empty() => {
                for p in many.iter().take(16) {
                    out.push(p.clone());
                }
            }
            _ => {}
        }
    }

    out.sort();
    out.dedup();
    out
}

fn parse_sym_module_id_first_line(sym_utf8: &str) -> Option<String> {
    let line = sym_utf8.lines().next()?.trim();
    if !line.starts_with("MODULE ") {
        return None;
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }
    Some(parts[3].to_string())
}

fn run_dump_syms_to_stdout(exe: &Path, input: &Path) -> Result<Vec<u8>, String> {
    let output = Command::new(exe)
        .arg(input)
        .output()
        .map_err(|e| format!("无法运行 dump_syms ({}): {e}", exe.display()))?;
    if !output.status.success() {
        return Err(format!(
            "dump_syms 处理失败: {}\n{}",
            input.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

fn materialize_breakpad_syms_from_pdbs(
    dump: &MmapMinidump,
    user_roots: &[PathBuf],
    dump_syms_exe: &Path,
    temp_sym_root: &Path,
) -> Result<String, String> {
    use std::fmt::Write;

    let mut log = String::from("======== PDB → .sym（本工具自动生成，供本次分析使用）========\n");

    let module_list: MinidumpModuleList = match dump.get_stream() {
        Ok(m) => m,
        Err(_) => {
            writeln!(&mut log, "(无模块列表流，跳过 PDB 转换)\n").ok();
            return Ok(log);
        }
    };

    let mut all_pdbs = Vec::new();
    for r in user_roots {
        collect_pdb_paths_under(r, 0, &mut all_pdbs);
    }
    all_pdbs.sort();
    let index = index_pdb_files_by_id_and_leaf(&all_pdbs);
    let by_leaf = pdb_paths_by_leaf_name(&all_pdbs);
    writeln!(&mut log, "在符号目录下共索引 {} 个 .pdb 文件。\n", all_pdbs.len()).ok();
    if !all_pdbs.is_empty() {
        const MAX_PDB_LIST: usize = 35;
        writeln!(&mut log, "已扫描到的 .pdb 路径（示例，供与「未找到」对照）：").ok();
        let nshow = all_pdbs.len().min(MAX_PDB_LIST);
        for p in all_pdbs.iter().take(nshow) {
            writeln!(&mut log, "  • {}", p.display()).ok();
        }
        if all_pdbs.len() > nshow {
            writeln!(
                &mut log,
                "  … 另有 {} 个未列出（共 {} 个）\n",
                all_pdbs.len() - nshow,
                all_pdbs.len()
            )
            .ok();
        } else {
            writeln!(&mut log).ok();
        }
    }

    let mut search_roots: Vec<PathBuf> = user_roots.to_vec();
    search_roots.push(temp_sym_root.to_path_buf());

    let mut converted = 0usize;
    let mut skipped_have_sym = 0usize;
    let mut skipped_no_module = 0usize;
    let mut skipped_no_pdb = 0usize;
    let mut failed = 0usize;
    let mut no_pdb_samples: Vec<String> = Vec::new();

    for module in module_list.iter() {
        if converted >= MAX_PDB_TO_SYM_PER_RUN {
            writeln!(
                &mut log,
                "已达单次转换上限 ({MAX_PDB_TO_SYM_PER_RUN})，其余模块未再尝试。\n"
            )
            .ok();
            break;
        }

        let Some(lookup) = breakpad_sym_lookup(module) else {
            skipped_no_module += 1;
            continue;
        };

        if sym_file_exists_for_module(module, &search_roots) {
            skipped_have_sym += 1;
            continue;
        }

        let candidates = candidate_pdb_paths_for_module(module, user_roots, &index, &by_leaf);
        if candidates.is_empty() {
            skipped_no_pdb += 1;
            const MAX_NO_PDB_SAMPLES: usize = 10;
            if no_pdb_samples.len() < MAX_NO_PDB_SAMPLES {
                let df = module
                    .debug_file()
                    .map(|s| s.into_owned())
                    .unwrap_or_else(|| "?".into());
                let id = module
                    .debug_identifier()
                    .map(|d| d.breakpad().to_string())
                    .unwrap_or_else(|| "?".into());
                no_pdb_samples.push(format!(
                    "  - {} | debug file: {} | id: {}",
                    module.code_file(),
                    df,
                    id
                ));
            }
            continue;
        }

        let expect = module
            .debug_identifier()
            .map(|d| normalize_breakpad_id_token(&d.breakpad().to_string()))
            .unwrap_or_default();

        let mut wrote = false;
        for pdb_path in candidates {
            let sym_bytes = match run_dump_syms_to_stdout(dump_syms_exe, &pdb_path) {
                Ok(b) => b,
                Err(e) => {
                    writeln!(&mut log, "✗ {}: {e}\n", pdb_path.display()).ok();
                    continue;
                }
            };

            let sym_text = String::from_utf8_lossy(&sym_bytes);
            let Some(sym_id) = parse_sym_module_id_first_line(&sym_text) else {
                writeln!(
                    &mut log,
                    "✗ {}: dump_syms 输出无有效 MODULE 行\n",
                    pdb_path.display()
                )
                .ok();
                continue;
            };

            let got = normalize_breakpad_id_token(&sym_id);
            if expect.len() >= 8 && !breakpad_ids_compatible(&expect, &got) {
                writeln!(
                    &mut log,
                    "✗ {}: ID 与 dump 不符（期望 {expect}，MODULE 为 {got}），换候选…\n",
                    pdb_path.display()
                )
                .ok();
                continue;
            }

            let out_path = temp_sym_root.join(&lookup.cache_rel);
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&out_path, &sym_bytes).map_err(|e| e.to_string())?;
            converted += 1;
            wrote = true;
            writeln!(
                &mut log,
                "✓ {} → {} ({})\n",
                pdb_path.display(),
                lookup.cache_rel,
                module.code_file()
            )
            .ok();
            break;
        }

        if !wrote {
            failed += 1;
        }
    }

    if skipped_no_pdb > 0 {
        writeln!(
            &mut log,
            "下列模块未找到可用 PDB（dump 中 debug file / id；仅示例 {} 条，共 {} 个模块无匹配 PDB）：\n",
            no_pdb_samples.len(),
            skipped_no_pdb
        )
        .ok();
        for line in &no_pdb_samples {
            writeln!(&mut log, "{line}").ok();
        }
        if skipped_no_pdb > no_pdb_samples.len() {
            writeln!(
                &mut log,
                "  … 其余 {} 个模块未逐项列出\n",
                skipped_no_pdb - no_pdb_samples.len()
            )
            .ok();
        } else {
            writeln!(&mut log).ok();
        }
    }

    writeln!(
        &mut log,
        "汇总: 新转换 {converted}，已有 .sym 跳过 {skipped_have_sym}，无 CodeView/lookup 跳过 {skipped_no_module}，未找到 PDB 跳过 {skipped_no_pdb}，尝试后仍失败 {failed}\n"
    )
    .ok();

    Ok(log)
}

fn dump_syms_exe_leaf() -> &'static str {
    if cfg!(windows) {
        "dump_syms.exe"
    } else {
        "dump_syms"
    }
}

fn find_dump_syms_in_dir(root: &Path) -> Result<PathBuf, String> {
    let leaf = dump_syms_exe_leaf();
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

fn sym_cache_dir_for_dump(app: &tauri::AppHandle, dump_path: &Path) -> Result<PathBuf, String> {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    dump_path.to_string_lossy().hash(&mut hasher);
    if let Ok(meta) = std::fs::metadata(dump_path) {
        meta.len().hash(&mut hasher);
    }
    let h = hasher.finish();
    let base = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?;
    let dir = base.join("generated-breakpad-syms").join(format!("{h:016x}"));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn resolve_dump_syms_executable(
    app: &tauri::AppHandle,
    manual: Option<&str>,
) -> Option<PathBuf> {
    if let Some(m) = manual {
        let t = m.trim();
        if !t.is_empty() {
            let p = PathBuf::from(t);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let base = app.path().app_local_data_dir().ok()?.join("bundled-dump_syms");
    find_dump_syms_in_dir(&base).ok()
}

fn needs_pdb_conversion_but_no_dump_syms(
    dump: &MmapMinidump,
    user_roots: &[PathBuf],
    temp_root: &Path,
) -> bool {
    let module_list: MinidumpModuleList = match dump.get_stream() {
        Ok(m) => m,
        Err(_) => return false,
    };
    let mut all_pdbs = Vec::new();
    for r in user_roots {
        collect_pdb_paths_under(r, 0, &mut all_pdbs);
    }
    if all_pdbs.is_empty() {
        return false;
    }
    let idx = index_pdb_files_by_id_and_leaf(&all_pdbs);
    let by_leaf = pdb_paths_by_leaf_name(&all_pdbs);
    let mut search_roots: Vec<PathBuf> = user_roots.to_vec();
    search_roots.push(temp_root.to_path_buf());
    for m in module_list.iter() {
        if breakpad_sym_lookup(m).is_none() {
            continue;
        }
        if sym_file_exists_for_module(m, &search_roots) {
            continue;
        }
        if candidate_pdb_paths_for_module(m, user_roots, &idx, &by_leaf)
            .first()
            .is_some()
        {
            return true;
        }
    }
    false
}

/// 返回：(SimpleSymbolSupplier 搜索路径, 可选 PDB 转换日志前缀)
fn prepare_symbol_paths(
    app: &tauri::AppHandle,
    dump: &MmapMinidump,
    dump_path: &Path,
    symbols_path: Option<&str>,
    dump_syms_manual: Option<&str>,
) -> Result<(Vec<PathBuf>, String), String> {
    let user_roots = symbol_search_paths(symbols_path);
    if user_roots.is_empty() {
        return Ok((vec![], String::new()));
    }

    let temp_root = sym_cache_dir_for_dump(app, dump_path)?;

    if let Some(exe) = resolve_dump_syms_executable(app, dump_syms_manual) {
        let log = materialize_breakpad_syms_from_pdbs(dump, &user_roots, &exe, &temp_root)?;
        let mut paths = vec![temp_root];
        paths.extend(user_roots);
        return Ok((paths, log));
    }

    if needs_pdb_conversion_but_no_dump_syms(dump, &user_roots, &temp_root) {
        return Err(
            "符号目录中有 .pdb 且缺少对应 .sym，但未找到 dump_syms。\n\
             请点击「拉取 dump_syms」或填写 dump_syms 路径后再分析。\n\
            （也可自行用 dump_syms 生成 Breakpad .sym 目录。）"
                .into(),
        );
    }

    let mut paths = vec![temp_root];
    paths.extend(user_roots);
    Ok((paths, String::new()))
}

fn merge_report_preamble(preamble: &str, report: String) -> String {
    if preamble.is_empty() {
        report
    } else {
        // 崩溃栈与摘要在前：长 PDB 目录容易把正文顶出可视区或占满 IPC/前端展示预算
        format!(
            "{report}\n\n======== PDB / 符号准备（自动生成，详见文末）========\n{preamble}"
        )
    }
}

/// `Found by: stack scanning` 的帧有时 `instruction` 不是良好返回地址，`.sym` 无法命中 FUNC；
/// `resume_address` 往往可对上符号与行号。合并探测结果并把 `instruction` 改为解析用的地址，使
/// `ProcessState::print` 能打出与 unwind 辅助输出一致的函数名 / 源码行。
async fn enrich_stack_scan_frames_using_resume_ip(state: &mut ProcessState, symbolizer: &Symbolizer) {
    for stack in &mut state.threads {
        for frame in &mut stack.frames {
            if frame.trust != FrameTrust::Scan {
                continue;
            }
            if frame.function_name.is_some() {
                continue;
            }
            let Some(module) = frame.module.as_ref() else {
                continue;
            };
            let resume = frame.resume_address;
            if resume == 0 || resume == frame.instruction {
                continue;
            }
            let base = module.base_address();
            let sz = module.size();
            if resume < base {
                continue;
            }
            if sz > 0 && resume >= base.saturating_add(sz) {
                continue;
            }
            let mut probe: StackFrame = frame.clone();
            probe.instruction = resume;
            if symbolizer.fill_symbol(module, &mut probe).await.is_err() {
                continue;
            }
            if probe.function_name.is_none() {
                continue;
            }
            frame.function_name = probe.function_name;
            frame.function_base = probe.function_base;
            frame.parameter_size = probe.parameter_size;
            frame.source_file_name = probe.source_file_name;
            frame.source_line = probe.source_line;
            frame.source_line_base = probe.source_line_base;
            frame.inlines = probe.inlines;
            frame.instruction = resume;
        }
    }
}

async fn analyze_embedded(
    app: &tauri::AppHandle,
    dump_path: &Path,
    symbols_path: Option<&str>,
    dump_syms_path: Option<&str>,
) -> Result<String, String> {
    let mut dump =
        Minidump::read_path(dump_path).map_err(|e| format!("无法读取 minidump: {e}"))?;
    let (paths, pdb_log) = prepare_symbol_paths(app, &dump, dump_path, symbols_path, dump_syms_path)?;
    let supplier = SimpleSymbolSupplier::new(paths);
    let symbolizer = Symbolizer::new(supplier);
    let mut state = process_minidump(&mut dump, &symbolizer)
        .await
        .map_err(|e| format!("处理 minidump 失败: {e}"))?;
    enrich_stack_scan_frames_using_resume_ip(&mut state, &symbolizer).await;
    let mut buf = Vec::new();
    state
        .print(&mut buf)
        .map_err(|e| format!("格式化报告失败: {e}"))?;
    let report = String::from_utf8_lossy(&buf).into_owned();
    Ok(merge_report_preamble(&pdb_log, report))
}

fn module_leaf(m: &minidump::MinidumpModule) -> String {
    let p = m.code_file();
    Path::new(p.as_ref())
        .file_name()
        .and_then(|s| s.to_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| p.into_owned())
}

/// 精简版报告：系统/崩溃摘要 + **仅崩溃线程**符号栈（无每帧寄存器、无其它线程）。
fn format_compact_crash_report(state: &ProcessState) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let _ = writeln!(s, "======== 崩溃摘要 ========");
    let _ = writeln!(s, "OS: {}", state.system_info.os.long_name());
    if let Some(ver) = state.system_info.format_os_version() {
        let _ = writeln!(s, "    {ver}");
    }
    let _ = writeln!(
        s,
        "CPU: {} × {}",
        state.system_info.cpu, state.system_info.cpu_count
    );

    if let Some(ref ci) = state.exception_info {
        let _ = writeln!(s, "\nCrash reason:  {}", ci.reason);
        if ci.adjusted_address.is_some() {
            let _ = writeln!(s, "Crash address: {} **", ci.address);
        } else {
            let _ = writeln!(s, "Crash address: {}", ci.address);
        }
        if let Some(ref istr) = ci.instruction_str {
            let _ = writeln!(s, "Crashing instruction: `{istr}`");
        }
    } else {
        let _ = writeln!(s, "\n（无 exception 信息）");
    }

    if let Some(pt) = state.process_create_time {
        let sec = state.time.duration_since(pt).unwrap_or_default().as_secs();
        let _ = writeln!(s, "Process uptime: {sec} seconds");
    }

    let crash_idx = state.requesting_thread.unwrap_or(0);
    if state.requesting_thread.is_none() {
        let _ = writeln!(
            s,
            "\n注意: minidump 未标注 requesting_thread，以下栈按线程 {crash_idx} 展示。"
        );
    }

    let Some(stack) = state.threads.get(crash_idx) else {
        let _ = writeln!(s, "\n（无法读取线程 {crash_idx}）");
        return s;
    };

    let crashed_lbl = if state.crashed() {
        "crashed"
    } else {
        "requested dump"
    };
    let _ = writeln!(s, "\n======== 崩溃线程调用栈（精简）========");
    let _ = writeln!(
        s,
        "Thread {} {} ({}) - tid: {}",
        crash_idx,
        stack.thread_name.as_deref().unwrap_or(""),
        crashed_lbl,
        stack.thread_id
    );
    let _ = writeln!(s, "（本线程共 {} 帧）", stack.frames.len());

    if stack.frames.is_empty() {
        let _ = writeln!(s, "<no frames>");
        return s;
    }

    for (fi, frame) in stack.frames.iter().enumerate() {
        let mod_sym = frame.module.as_ref().map(module_leaf).unwrap_or_default();
        let func = frame.function_name.as_deref().unwrap_or("");
        let src = match (&frame.source_file_name, &frame.source_line) {
            (Some(f), Some(l)) => format!(
                " [{}:{}]",
                Path::new(f.as_str())
                    .file_name()
                    .and_then(|x| x.to_str())
                    .unwrap_or(f.as_str()),
                l
            ),
            _ => String::new(),
        };

        if func.is_empty() {
            if let Some(m) = &frame.module {
                let off = frame.instruction.saturating_sub(m.base_address());
                let _ = writeln!(s, "{fi:2}  {mod_sym} + {off:#x}");
            } else {
                let _ = writeln!(s, "{fi:2}  {:#x}", frame.instruction);
            }
        } else {
            let _ = writeln!(s, "{fi:2}  {mod_sym}!{func}{src}");
        }
        let _ = writeln!(s, "     ({})", frame.trust.description());
    }

    s
}

/// 仅输出单条线程的 minidump-unwind 帧详情（instruction / resume / trust）。
fn format_unwind_frame_details_for_thread(state: &ProcessState, ti: usize) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let Some(stack) = state.threads.get(ti) else {
        let _ = writeln!(out, "(无此线程索引 {ti})");
        return out;
    };
    if stack.info == CallStackInfo::DumpThreadSkipped {
        let _ = writeln!(out, "(线程 {ti} 在 dump 中被跳过)");
        return out;
    }
    let _ = writeln!(
        out,
        "--- 线程 {ti} {} (tid {}) {:?} ---",
        stack.thread_name.as_deref().unwrap_or(""),
        stack.thread_id,
        stack.info
    );
    if stack.frames.is_empty() {
        let _ = writeln!(out, "  (无栈帧)");
        return out;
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
    out
}

/// `compact`: 崩溃摘要 + 精简栈 + 单线程 ip/resume/trust；否则 `ProcessState::print()` 全文 + 同线程 unwind 详情。
async fn analyze_embedded_unwind(
    app: &tauri::AppHandle,
    dump_path: &Path,
    symbols_path: Option<&str>,
    dump_syms_path: Option<&str>,
    compact: bool,
) -> Result<String, String> {
    let mut dump =
        Minidump::read_path(dump_path).map_err(|e| format!("无法读取 minidump: {e}"))?;
    let (paths, pdb_log) = prepare_symbol_paths(app, &dump, dump_path, symbols_path, dump_syms_path)?;
    let supplier = SimpleSymbolSupplier::new(paths);
    let symbolizer = Symbolizer::new(supplier);
    let options = ProcessorOptions::unstable_all();
    let mut state = process_minidump_with_options(&mut dump, &symbolizer, options)
        .await
        .map_err(|e| format!("处理 minidump 失败: {e}"))?;
    enrich_stack_scan_frames_using_resume_ip(&mut state, &symbolizer).await;
    let crash_idx = state.requesting_thread.unwrap_or(0);

    let report = if compact {
        let mut r = format_compact_crash_report(&state);
        r.push_str(
            "\n======== 同线程 unwind 详情（ip / resume / trust）========\n\
             ProcessorOptions::unstable_all\n\n",
        );
        r.push_str(&format_unwind_frame_details_for_thread(&state, crash_idx));
        r
    } else {
        let mut buf = Vec::new();
        state
            .print(&mut buf)
            .map_err(|e| format!("格式化报告失败: {e}"))?;
        let mut r = String::from_utf8_lossy(&buf).into_owned();
        r.push_str(
            "\n======== 崩溃线程 unwind 详情（ip / resume / trust）========\n\
             ProcessorOptions::unstable_all\n\n",
        );
        r.push_str(&format_unwind_frame_details_for_thread(&state, crash_idx));
        r
    };

    Ok(merge_report_preamble(&pdb_log, report))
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
async fn analyze_minidump(
    app: tauri::AppHandle,
    dump_path: String,
    stackwalk_path: Option<String>,
    symbols_path: Option<String>,
    dump_syms_path: Option<String>,
) -> Result<String, String> {
    let dump = Path::new(&dump_path);
    if !dump.is_file() {
        return Err(format!("dump 文件不存在: {}", dump_path));
    }

    let sym = symbols_path.clone();

    if let Some(ref sp) = stackwalk_path {
        let t = sp.trim();
        if !t.is_empty() {
            let exe = Path::new(t);
            if exe.is_file() {
                let exe = exe.to_path_buf();
                let dp = dump_path.clone();
                return tokio::task::spawn_blocking(move || {
                    run_external_exe(&exe, &dp, sym.as_deref())
                })
                .await
                .map_err(|e| format!("外部栈工具任务失败: {e}"))?;
            }
            return Err(format!(
                "外部 minidump_stackwalk 路径不是文件: {}",
                sp.trim()
            ));
        }
    }

    analyze_embedded(
        &app,
        dump,
        sym.as_deref(),
        dump_syms_path.as_deref(),
    )
    .await
}

/// 内置 rust-minidump + `unstable_all`；末尾附崩溃线程 ip/resume/trust。`compact=true` 为精简摘要栈，
/// `compact=false` 为 `ProcessState::print()` 全线程长报告（不调用外部 exe）。
#[tauri::command]
async fn analyze_minidump_unwind_detailed(
    app: tauri::AppHandle,
    dump_path: String,
    symbols_path: Option<String>,
    dump_syms_path: Option<String>,
    compact: bool,
) -> Result<String, String> {
    let dump = Path::new(&dump_path);
    if !dump.is_file() {
        return Err(format!("dump 文件不存在: {}", dump_path));
    }
    let sym = symbols_path.as_deref();
    analyze_embedded_unwind(
        &app,
        dump,
        sym,
        dump_syms_path.as_deref(),
        compact,
    )
    .await
}

// ---- rust-minidump GitHub Release 下载（官方预编译） ----

const GITHUB_RELEASES_LATEST: &str =
    "https://api.github.com/repos/rust-minidump/rust-minidump/releases/latest";

const GITHUB_DUMP_SYMS_LATEST: &str =
    "https://api.github.com/repos/mozilla/dump_syms/releases/latest";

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

fn platform_mozilla_dump_syms_asset_name() -> Result<&'static str, String> {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        return Ok("dump_syms-x86_64-pc-windows-msvc.zip");
    }
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Ok("dump_syms-x86_64-unknown-linux-gnu.tar.xz");
    }
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        return Ok("dump_syms-aarch64-apple-darwin.tar.xz");
    }
    if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        return Ok("dump_syms-x86_64-apple-darwin.tar.xz");
    }
    Err("当前平台暂无 Mozilla dump_syms 预编译包（见 https://github.com/mozilla/dump_syms/releases ）".into())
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

async fn fetch_github_release_asset(
    releases_latest_url: &str,
    asset_name: &str,
    release_hint: &str,
) -> Result<Vec<u8>, String> {
    let client = reqwest::Client::builder()
        .user_agent("minidump_stackwalk_viewer/0.1 (github release fetch)")
        .build()
        .map_err(|e| e.to_string())?;

    let release: GhRelease = client
        .get(releases_latest_url)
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
                "release {} 中未找到资源文件 {asset_name}，请手动前往 {release_hint} 下载",
                release.tag_name
            )
        })?;

    client
        .get(&asset.browser_download_url)
        .send()
        .await
        .map_err(|e| format!("下载失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("下载 HTTP 错误: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("读取下载内容失败: {e}"))
        .map(|b| b.to_vec())
}

/// 从 GitHub 拉取当前平台对应的 [rust-minidump](https://github.com/rust-minidump/rust-minidump) 预编译 `minidump-stackwalk`，
/// 解压到应用本地数据目录并返回可执行文件绝对路径。
#[tauri::command]
async fn download_minidump_stackwalk(app: tauri::AppHandle) -> Result<String, String> {
    let asset_name = platform_release_asset_name()?;
    let bytes = fetch_github_release_asset(
        GITHUB_RELEASES_LATEST,
        asset_name,
        "https://github.com/rust-minidump/rust-minidump/releases",
    )
    .await?;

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

/// 从 [mozilla/dump_syms](https://github.com/mozilla/dump_syms) 拉取预编译 `dump_syms`，用于把 PDB 转为 Breakpad `.sym`。
#[tauri::command]
async fn download_mozilla_dump_syms(app: tauri::AppHandle) -> Result<String, String> {
    let asset_name = platform_mozilla_dump_syms_asset_name()?;
    let bytes = fetch_github_release_asset(
        GITHUB_DUMP_SYMS_LATEST,
        asset_name,
        "https://github.com/mozilla/dump_syms/releases",
    )
    .await?;

    let base = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?
        .join("bundled-dump_syms");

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

    let exe = find_dump_syms_in_dir(&base)?;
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
            download_minidump_stackwalk,
            download_mozilla_dump_syms,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
