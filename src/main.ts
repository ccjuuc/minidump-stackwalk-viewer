import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { open } from "@tauri-apps/plugin-dialog";

const STORAGE_EXE = "minidump_stackwalk_exe";
const STORAGE_SYM = "minidump_symbols_dir";

const stackwalkPath = document.getElementById("stackwalkPath") as HTMLInputElement;
const symbolsPath = document.getElementById("symbolsPath") as HTMLInputElement;
const btnDownloadStackwalk = document.getElementById(
  "btnDownloadStackwalk",
) as HTMLButtonElement;
const btnPickExe = document.getElementById("btnPickExe") as HTMLButtonElement;
const btnPickSym = document.getElementById("btnPickSym") as HTMLButtonElement;
const btnAnalyze = document.getElementById("btnAnalyze") as HTMLButtonElement;
const btnAnalyzeUnwindDetailed = document.getElementById(
  "btnAnalyzeUnwindDetailed",
) as HTMLButtonElement;
const btnCopy = document.getElementById("btnCopy") as HTMLButtonElement;
const dropzone = document.getElementById("dropzone") as HTMLElement;
const currentFile = document.getElementById("currentFile") as HTMLParagraphElement;
const output = document.getElementById("output") as HTMLPreElement;

let currentDumpPath: string | null = null;

function loadSettings() {
  stackwalkPath.value = localStorage.getItem(STORAGE_EXE) ?? "";
  symbolsPath.value = localStorage.getItem(STORAGE_SYM) ?? "";
}

function saveSettings() {
  localStorage.setItem(STORAGE_EXE, stackwalkPath.value.trim());
  localStorage.setItem(STORAGE_SYM, symbolsPath.value.trim());
}

function setDumpPath(path: string) {
  currentDumpPath = path;
  currentFile.textContent = path;
  const on = !path;
  btnAnalyze.disabled = on;
  btnAnalyzeUnwindDetailed.disabled = on;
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
    const text = await invoke<string>("analyze_minidump", {
      dumpPath: currentDumpPath,
      stackwalkPath: exe.length > 0 ? exe : null,
      symbolsPath: sym.length > 0 ? sym : null,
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
  output.textContent =
    "正在用 minidump-unwind 详细模式解析（内置处理器 + unstable_all）…";
  btnAnalyze.disabled = true;
  btnAnalyzeUnwindDetailed.disabled = true;
  try {
    const sym = symbolsPath.value.trim();
    const text = await invoke<string>("analyze_minidump_unwind_detailed", {
      dumpPath: currentDumpPath,
      symbolsPath: sym.length > 0 ? sym : null,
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

stackwalkPath.addEventListener("change", () => {
  saveSettings();
  const off = !currentDumpPath;
  btnAnalyze.disabled = off;
  btnAnalyzeUnwindDetailed.disabled = off;
});
symbolsPath.addEventListener("change", saveSettings);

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
