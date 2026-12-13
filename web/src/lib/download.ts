/** 浏览器端保存文件：文本导出、带令牌的接口下载。 */
import { http, type Query } from "./api";

export function safeFilename(name: string): string {
  const cleaned = name.replace(/[\\/:*?"<>|\r\n]+/g, "_").trim();
  return cleaned || "download";
}

export function saveBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1500);
}

export function saveText(filename: string, text: string, mime = "text/plain;charset=utf-8") {
  saveBlob(filename, new Blob([text], { type: mime }));
}

/** 调用导出接口并保存；后端在 Content-Disposition 里给了文件名就用它的 */
export async function saveFromApi(path: string, fallbackName: string, query?: Query) {
  const { blob, filename } = await http.blob(path, query);
  saveBlob(safeFilename(filename ?? fallbackName), blob);
}
