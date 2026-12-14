// Sample values for what the control plane has no field for yet. Pages that show these
// mark them as not wired; nothing here is read from or written to a backend.

export type ClassLevel = "off" | "observe" | "balanced" | "strict";

export const SEMANTIC_CLASSES: { key: string; zh: string; en: string; hintZh: string; hintEn: string; sample: ClassLevel }[] = [
  { key: "sqli", zh: "SQL 注入", en: "SQL injection", hintZh: "联合查询、堆叠语句、延时与读写文件", hintEn: "Union queries, stacked statements, delays and file access", sample: "balanced" },
  { key: "xss", zh: "XSS", en: "XSS", hintZh: "脚本标签、事件属性、javascript: 地址", hintEn: "Script tags, event attributes, javascript: URLs", sample: "balanced" },
  { key: "command-injection", zh: "命令注入", en: "Command injection", hintZh: "命令分隔符、子命令替换、常见系统命令", hintEn: "Command separators, substitutions, common system commands", sample: "observe" },
  { key: "path", zh: "路径穿越与文件包含", en: "Path traversal and file inclusion", hintZh: "../ 穿越、敏感系统文件、远程包含", hintEn: "../ traversal, sensitive system files, remote inclusion", sample: "strict" },
  { key: "template-injection", zh: "模板与表达式注入", en: "Template and expression injection", hintZh: "模板语法、表达式语言求值", hintEn: "Template syntax, expression-language evaluation", sample: "observe" },
];
