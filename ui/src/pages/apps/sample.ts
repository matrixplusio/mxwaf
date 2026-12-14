// Sample levels for the semantic classes; shown only with the sample backend, beside a
// "not wired" mark.
export const SAMPLE_SEMANTIC: { kind: string; zh: string; en: string; level: number }[] = [
  { kind: "sqli", zh: "SQL 注入", en: "SQL injection", level: 2 },
  { kind: "xss", zh: "跨站脚本 XSS", en: "Cross-site scripting", level: 2 },
  { kind: "command-injection", zh: "命令注入", en: "Command injection", level: 3 },
  { kind: "path-traversal", zh: "路径穿越与文件包含", en: "Path traversal and file inclusion", level: 2 },
  { kind: "template-injection", zh: "模板与表达式注入", en: "Template and expression injection", level: 1 },
];
