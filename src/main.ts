import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { open } from "@tauri-apps/plugin-dialog";

const STORAGE_EXE = "minidump_stackwalk_exe";
const STORAGE_SYM = "minidump_symbols_dir";
const STORAGE_DUMP_SYMS = "minidump_dump_syms_exe";
const STORAGE_UNWIND_MODE = "minidump_unwind_mode";

const stackwalkPath = document.getElementById("stackwalkPath") as HTMLInputElement;
const dumpSymsPath = document.getElementById("dumpSymsPath") as HTMLInputElement;
const symbolsPath = document.getElementById("symbolsPath") as HTMLInputElement;
const btnDownloadStackwalk = document.getElementById(
  "btnDownloadStackwalk",
) as HTMLButtonElement;
const btnDownloadDumpSyms = document.getElementById(
  "btnDownloadDumpSyms",
) as HTMLButtonElement;
const btnPickExe = document.getElementById("btnPickExe") as HTMLButtonElement;
const btnPickDumpSyms = document.getElementById("btnPickDumpSyms") as HTMLButtonElement;
const btnPickSym = document.getElementById("btnPickSym") as HTMLButtonElement;
const btnAnalyze = document.getElementById("btnAnalyze") as HTMLButtonElement;
const btnAnalyzeUnwindDetailed = document.getElementById(
  "btnAnalyzeUnwindDetailed",
) as HTMLButtonElement;
const unwindMode = document.getElementById("unwindMode") as HTMLSelectElement;
const btnCopy = document.getElementById("btnCopy") as HTMLButtonElement;
const dropzone = document.getElementById("dropzone") as HTMLElement;
const currentFile = document.getElementById("currentFile") as HTMLParagraphElement;
const output = document.getElementById("output") as HTMLPreElement;

let currentDumpPath: string | null = null;

function loadSettings() {
  stackwalkPath.value = localStorage.getItem(STORAGE_EXE) ?? "";
  dumpSymsPath.value = localStorage.getItem(STORAGE_DUMP_SYMS) ?? "";
  symbolsPath.value = localStorage.getItem(STORAGE_SYM) ?? "";
  const um = localStorage.getItem(STORAGE_UNWIND_MODE);
  unwindMode.value = um === "full" ? "full" : "compact";
}

function saveSettings() {
  localStorage.setItem(STORAGE_EXE, stackwalkPath.value.trim());
  localStorage.setItem(STORAGE_DUMP_SYMS, dumpSymsPath.value.trim());
  localStorage.setItem(STORAGE_SYM, symbolsPath.value.trim());
}

function setDumpPath(path: string) {
  currentDumpPath = path;
  currentFile.textContent = path;
  const on = !path;
  btnAnalyze.disabled = on;
  btnAnalyzeUnwindDetailed.disabled = on || btnAnalyzeUnwindDetailed.classList.contains("is-loading");
}

function setUnwindRunning(running: boolean) {
  btnAnalyzeUnwindDetailed.classList.toggle("is-loading", running);
  unwindMode.disabled = running;
  const noDump = !currentDumpPath;
  btnAnalyze.disabled = running || noDump;
  btnAnalyzeUnwindDetailed.disabled = running || noDump;
}

async function runAnalyze() {
  if (!currentDumpPath) return;
  saveSettings();
  const exe = stackwalkPath.value.trim();
  output.textContent = exe
    ? "正在调用外部 minidump_stackwalk…"
    : "正在使用内置栈解析（rust-minidump）…";
  btnAnalyze.disabled = true;
  btnAnalyzeUnwindDetailed.disabled = true;
  try {
    const sym = symbolsPath.value.trim();
    const d_syms = dumpSymsPath.value.trim();
    const text = await invoke<string>("analyze_minidump", {
      dumpPath: currentDumpPath,
      stackwalkPath: exe.length > 0 ? exe : null,
      symbolsPath: sym.length > 0 ? sym : null,
      dumpSymsPath: d_syms.length > 0 ? d_syms : null,
    });
    output.textContent = text;
    btnCopy.disabled = false;
  } catch (e) {
    output.textContent =
      typeof e === "string" ? e : e instanceof Error ? e.message : String(e);
    btnCopy.disabled = output.textContent.length === 0;
  } finally {
    const off = !currentDumpPath;
    btnAnalyze.disabled = off;
    btnAnalyzeUnwindDetailed.disabled = off;
  }
}

async function runAnalyzeUnwindDetailed() {
  if (!currentDumpPath) return;
  saveSettings();
  localStorage.setItem(STORAGE_UNWIND_MODE, unwindMode.value);
  setUnwindRunning(true);
  try {
    const sym = symbolsPath.value.trim();
    const d_syms = dumpSymsPath.value.trim();
    const compact = unwindMode.value !== "full";
    const text = await invoke<string>("analyze_minidump_unwind_detailed", {
      dumpPath: currentDumpPath,
      symbolsPath: sym.length > 0 ? sym : null,
      dumpSymsPath: d_syms.length > 0 ? d_syms : null,
      compact,
    });
    output.textContent = text;
    btnCopy.disabled = false;
  } catch (e) {
    output.textContent =
      typeof e === "string" ? e : e instanceof Error ? e.message : String(e);
    btnCopy.disabled = output.textContent.length === 0;
  } finally {
    setUnwindRunning(false);
  }
}

stackwalkPath.addEventListener("change", () => {
  saveSettings();
  const off = !currentDumpPath;
  btnAnalyze.disabled = off;
  btnAnalyzeUnwindDetailed.disabled = off;
});
symbolsPath.addEventListener("change", saveSettings);
dumpSymsPath.addEventListener("change", saveSettings);
unwindMode.addEventListener("change", () => {
  localStorage.setItem(STORAGE_UNWIND_MODE, unwindMode.value);
});

btnDownloadStackwalk.addEventListener("click", async () => {
  const prev = output.textContent;
  btnDownloadStackwalk.disabled = true;
  output.textContent =
    "正在从 rust-minidump 最新 Release 下载当前平台的 minidump-stackwalk…";
  try {
    const path = await invoke<string>("download_minidump_stackwalk");
    stackwalkPath.value = path;
    saveSettings();
    output.textContent =
      prev && prev.length > 0
        ? prev + `\n\n已写入可执行路径：\n${path}`
        : `已下载并解压，可执行路径：\n${path}`;
  } catch (e) {
    output.textContent =
      typeof e === "string" ? e : e instanceof Error ? e.message : String(e);
  } finally {
    btnDownloadStackwalk.disabled = false;
  }
});

btnDownloadDumpSyms.addEventListener("click", async () => {
  const prev = output.textContent;
  btnDownloadDumpSyms.disabled = true;
  output.textContent = "正在从 mozilla/dump_syms 最新 Release 下载当前平台的 dump_syms…";
  try {
    const path = await invoke<string>("download_mozilla_dump_syms");
    dumpSymsPath.value = path;
    saveSettings();
    output.textContent =
      prev && prev.length > 0
        ? prev + `\n\n已写入 dump_syms 路径：\n${path}`
        : `已下载并解压，dump_syms 路径：\n${path}`;
  } catch (e) {
    output.textContent =
      typeof e === "string" ? e : e instanceof Error ? e.message : String(e);
  } finally {
    btnDownloadDumpSyms.disabled = false;
  }
});

btnPickExe.addEventListener("click", async () => {
  const f = await open({
    multiple: false,
    filters: [{ name: "Executable", extensions: ["exe"] }],
  });
  if (typeof f === "string") {
    stackwalkPath.value = f;
    saveSettings();
    const off = !currentDumpPath;
    btnAnalyze.disabled = off;
    btnAnalyzeUnwindDetailed.disabled = off;
  }
});

btnPickDumpSyms.addEventListener("click", async () => {
  const f = await open({
    multiple: false,
    filters: [{ name: "dump_syms", extensions: ["exe"] }],
  });
  if (typeof f === "string") {
    dumpSymsPath.value = f;
    saveSettings();
  }
});

btnPickSym.addEventListener("click", async () => {
  const d = await open({
    directory: true,
    multiple: false,
  });
  if (typeof d === "string") {
    symbolsPath.value = d;
    saveSettings();
  }
});

btnAnalyze.addEventListener("click", () => void runAnalyze());
btnAnalyzeUnwindDetailed.addEventListener("click", () => void runAnalyzeUnwindDetailed());

btnCopy.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(output.textContent ?? "");
  } catch {
    /* ignore */
  }
});

["dragenter", "dragover"].forEach((ev) => {
  dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    e.stopPropagation();
    dropzone.classList.add("dragover");
  });
});
["dragleave", "drop"].forEach((ev) => {
  dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    e.stopPropagation();
    dropzone.classList.remove("dragover");
  });
});

dropzone.addEventListener("drop", (e) => {
  const dt = e.dataTransfer;
  if (!dt?.files?.length) return;
  // 浏览器内拖放只有文件名时无法得到绝对路径 —— 使用 Tauri 的 onDragDropEvent
  const name = dt.files[0]?.name ?? "";
  if (name.toLowerCase().endsWith(".dmp")) {
    currentFile.textContent =
      "请从资源管理器拖入文件（需要完整路径）；浏览器内拖放仅显示: " + name;
  }
});

dropzone.addEventListener("click", async () => {
  const f = await open({
    multiple: false,
    filters: [{ name: "Minidump", extensions: ["dmp"] }],
  });
  if (typeof f === "string") setDumpPath(f);
});

void (async () => {
  await getCurrentWindow().onDragDropEvent((event) => {
    if (event.payload.type !== "drop") return;
    const paths = event.payload.paths;
    const dump = paths.find((p) => p.toLowerCase().endsWith(".dmp"));
    const pick = dump ?? paths[0];
    if (pick) {
      setDumpPath(pick);
      if (!dump && pick)
        currentFile.textContent = pick + "（扩展名非 .dmp，若为 minidump 仍可分析）";
    }
  });
})();

loadSettings();
{
  const off = !currentDumpPath;
  btnAnalyze.disabled = off;
  btnAnalyzeUnwindDetailed.disabled = off;
}
