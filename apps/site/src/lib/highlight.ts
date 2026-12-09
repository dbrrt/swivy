const zigKeywords = new Set([
  "and",
  "anytype",
  "break",
  "catch",
  "comptime",
  "const",
  "continue",
  "defer",
  "else",
  "enum",
  "error",
  "export",
  "extern",
  "false",
  "fn",
  "for",
  "if",
  "inline",
  "null",
  "or",
  "orelse",
  "packed",
  "pub",
  "return",
  "struct",
  "switch",
  "test",
  "true",
  "try",
  "undefined",
  "union",
  "unreachable",
  "var",
  "void",
  "while",
]);

function esc(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function span(kind: string, value: string): string {
  return `<span class="${kind}">${esc(value)}</span>`;
}

function isIdent(char: string): boolean {
  return /[A-Za-z0-9_]/.test(char);
}

function readWhile(source: string, start: number, pred: (char: string) => boolean): number {
  let i = start;
  while (i < source.length && pred(source[i])) i += 1;
  return i;
}

function highlightZig(source: string): string {
  let out = "";
  let i = 0;
  while (i < source.length) {
    const char = source[i];
    if (/\s/.test(char)) {
      const end = readWhile(source, i, (c) => /\s/.test(c));
      out += source.slice(i, end);
      i = end;
      continue;
    }
    if (char === "/" && source[i + 1] === "/") {
      const end = source.indexOf("\n", i);
      const stop = end === -1 ? source.length : end;
      out += span("cm", source.slice(i, stop));
      i = stop;
      continue;
    }
    if (char === '"') {
      let end = i + 1;
      while (end < source.length && source[end] !== '"') {
        end += source[end] === "\\" ? 2 : 1;
      }
      if (end < source.length) end += 1;
      out += span("st", source.slice(i, end));
      i = end;
      continue;
    }
    if (char === "@") {
      const end = readWhile(source, i + 1, isIdent);
      out += span("bi", source.slice(i, end));
      i = end;
      continue;
    }
    if (/[0-9]/.test(char)) {
      const end = readWhile(source, i, (c) => /[0-9]/.test(c));
      out += span("nu", source.slice(i, end));
      i = end;
      continue;
    }
    if (/[A-Za-z_]/.test(char)) {
      const end = readWhile(source, i, isIdent);
      const word = source.slice(i, end);
      if (zigKeywords.has(word)) out += span("kw", word);
      else if (source[end] === "(") out += span("fn", word);
      else if (/[A-Z]/.test(word[0])) out += span("ty", word);
      else out += esc(word);
      i = end;
      continue;
    }
    if (char === "." && /[A-Za-z_]/.test(source[i + 1] ?? "")) {
      const end = readWhile(source, i + 1, isIdent);
      const word = source.slice(i, end);
      if (source[end] === "(") out += span("fn", word);
      else if (/[A-Z]/.test(word[1] ?? "")) out += span("ty", word);
      else out += span("fd", word);
      i = end;
      continue;
    }
    if (char === ".") {
      out += span("op", ".");
      i += 1;
      continue;
    }
    const end = readWhile(source, i, (c) => !/[\s"'A-Za-z0-9_@.]/.test(c));
    out += span("op", source.slice(i, end === i ? i + 1 : end));
    i = end === i ? i + 1 : end;
  }
  return out;
}

function highlightShell(source: string): string {
  let out = "";
  let i = 0;
  let word = 0;
  while (i < source.length) {
    const char = source[i];
    if (char === "\n") {
      out += char;
      word = 0;
      i += 1;
      continue;
    }
    if (/\s/.test(char)) {
      const end = readWhile(source, i, (c) => /\s/.test(c) && c !== "\n");
      out += source.slice(i, end);
      i = end;
      continue;
    }
    const end = readWhile(source, i, (c) => !/\s/.test(c));
    const token = source.slice(i, end);
    if (token.startsWith("--")) out += span("fl", token);
    else if (/^(git\+|https?:)/.test(token)) out += span("st", token);
    else if (word === 0) out += span("kw", token);
    else if (word === 1) out += span("fn", token);
    else out += span("tg", token);
    word += 1;
    i = end;
  }
  return out;
}

export function highlight(source: string, lang: "zig" | "shell"): string {
  if (lang === "shell") return highlightShell(source);
  return highlightZig(source);
}

const severities: Record<string, string> = {
  CRITICAL: "sev-critical",
  HIGH: "sev-high",
  MEDIUM: "sev-medium",
  LOW: "sev-low",
  UNKNOWN: "sev-unknown",
};

export function highlightReport(source: string): string {
  return source
    .split("\n")
    .map((line) => {
      if (line === "no known vulnerabilities found") return span("report-clear", line);
      if (line.startsWith("== ") && line.endsWith(" ==")) return span("report-section", line);
      if (line.includes(" vulnerable package")) return span("report-count", line);
      return esc(line).replace(/\b(CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN)\b/g, (word) => span(severities[word], word));
    })
    .join("\n");
}

export function highlightJson(source: string): string {
  let out = "";
  let i = 0;
  while (i < source.length) {
    const char = source[i];
    if (char === '"') {
      let end = i + 1;
      while (end < source.length && source[end] !== '"') {
        end += source[end] === "\\" ? 2 : 1;
      }
      if (end < source.length) end += 1;
      const token = source.slice(i, end);
      const isKey = /^\s*:/.test(source.slice(end));
      out += span(isKey ? "report-key" : "st", token);
      i = end;
      continue;
    }
    if (char === "-" || /[0-9]/.test(char)) {
      const end = readWhile(source, i, (c) => /[0-9.eE+-]/.test(c));
      out += span("nu", source.slice(i, end === i ? i + 1 : end));
      i = end === i ? i + 1 : end;
      continue;
    }
    const word = source.startsWith("true", i) ? "true" : source.startsWith("false", i) ? "false" : source.startsWith("null", i) ? "null" : "";
    if (word && !isIdent(source[i + word.length] ?? "")) {
      out += span("kw", word);
      i += word.length;
      continue;
    }
    out += esc(char);
    i += 1;
  }
  return out;
}
