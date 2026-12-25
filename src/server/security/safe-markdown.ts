import "server-only";

export type SafeInlineToken =
  | { type: "text"; text: string }
  | { type: "code"; text: string }
  | { type: "strong"; text: string }
  | { type: "em"; text: string }
  | { type: "link"; label: string; href: string };

export type SafeMarkdownBlock =
  | { type: "heading"; level: 1 | 2 | 3 | 4 | 5 | 6; tokens: SafeInlineToken[] }
  | { type: "paragraph"; tokens: SafeInlineToken[] }
  | { type: "code_block"; language: string; code: string }
  | { type: "list"; items: SafeInlineToken[][] }
  | { type: "blockquote"; tokens: SafeInlineToken[] };

export const MAX_MARKDOWN_LENGTH = 32_768;
const MAX_URL_LENGTH = 2048;

const ALLOWED_PROTOCOLS = new Set(["https:", "http:"]);
const SAFE_LANG_RE = /^[a-z0-9_-]{0,24}$/i;
const HEADING_LINE_RE = /^(#{1,6}) (.*)$/;
const WORD_CHAR_RE = /[\p{L}\p{N}_]/u;

function isWordCharAt(str: string, idx: number): boolean {
  if (idx < 0 || idx >= str.length) {
    return false;
  }
  return WORD_CHAR_RE.test(str.charAt(idx));
}

export function escapeHtml(input: string): string {
  return input
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export function sanitizeMarkdownUrl(rawUrl: string): string | null {
  if (hasControlChar(rawUrl)) {
    return null;
  }
  const cleaned = rawUrl.trim();
  if (cleaned.length === 0 || cleaned.length > MAX_URL_LENGTH) {
    return null;
  }
  if (/\s/.test(cleaned)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    return null;
  }
  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    return null;
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return null;
  }
  return parsed.toString();
}

function buildMatchingParenMap(line: string): Map<number, number> {
  const stack: number[] = [];
  const matches = new Map<number, number>();
  for (let i = 0; i < line.length; i++) {
    const ch = line.charAt(i);
    if (ch === "(") {
      stack.push(i);
    } else if (ch === ")") {
      const openIdx = stack.pop();
      if (openIdx !== undefined && i - openIdx <= MAX_URL_LENGTH + 2) {
        matches.set(openIdx, i);
      }
    }
  }
  return matches;
}

function buildNextCloseBracketTable(line: string): Int32Array {
  const next = new Int32Array(line.length + 1);
  let closest = -1;
  next[line.length] = -1;
  for (let i = line.length - 1; i >= 0; i--) {
    if (line.charAt(i) === "]") {
      closest = i;
    }
    next[i] = closest;
  }
  return next;
}

function parseInlineTokens(line: string): SafeInlineToken[] {
  const tokens: SafeInlineToken[] = [];
  const parenMap = buildMatchingParenMap(line);
  const nextCloseBracket = parenMap.size > 0 ? buildNextCloseBracketTable(line) : null;
  const lastTick = line.lastIndexOf("`");
  const lastBold = line.lastIndexOf("**");
  const lastStar = line.lastIndexOf("*");
  const lastUnder = line.lastIndexOf("_");

  // Breaker #10 (M13): Precompute valid CommonMark closing underscore positions in strict O(N)
  const validCloseUnders: number[] = [];
  if (lastUnder > 0) {
    for (let k = 0; k <= lastUnder; k++) {
      if (line.charAt(k) === "_" && !isWordCharAt(line, k + 1)) {
        validCloseUnders.push(k);
      }
    }
  }
  let closeUnderPtr = 0;

  let i = 0;
  let plainBuffer = "";

  const flushPlain = () => {
    if (plainBuffer.length > 0) {
      tokens.push({ type: "text", text: plainBuffer });
      plainBuffer = "";
    }
  };

  while (i < line.length) {
    const ch = line.charAt(i);

    // Block all markdown images ![alt](url) to prevent external IP tracking pixels
    if (ch === "!" && line.charAt(i + 1) === "[" && nextCloseBracket !== null) {
      const closeBracket = nextCloseBracket[i + 2] ?? -1;
      if (closeBracket !== -1 && line.charAt(closeBracket + 1) === "(") {
        const closeParen = parenMap.get(closeBracket + 1);
        if (closeParen !== undefined) {
          flushPlain();
          tokens.push({ type: "text", text: "[Image blocked]" });
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Inline links [label](url)
    if (ch === "[" && nextCloseBracket !== null) {
      const closeBracket = nextCloseBracket[i + 1] ?? -1;
      if (closeBracket !== -1 && line.charAt(closeBracket + 1) === "(") {
        const closeParen = parenMap.get(closeBracket + 1);
        if (closeParen !== undefined) {
          const label = line.slice(i + 1, closeBracket);
          const rawUrl = line.slice(closeBracket + 2, closeParen);
          const safeHref = sanitizeMarkdownUrl(rawUrl);
          flushPlain();
          if (safeHref) {
            tokens.push({ type: "link", label: label || safeHref, href: safeHref });
          } else {
            tokens.push({ type: "text", text: label });
          }
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Inline code `...`
    if (ch === "`" && lastTick > i) {
      const endTick = line.indexOf("`", i + 1);
      if (endTick !== -1) {
        flushPlain();
        tokens.push({ type: "code", text: line.slice(i + 1, endTick) });
        i = endTick + 1;
        continue;
      }
    }

    // Bold **...**
    if (ch === "*" && line.charAt(i + 1) === "*" && lastBold > i + 2) {
      const endBold = line.indexOf("**", i + 2);
      if (endBold !== -1 && endBold > i + 2) {
        flushPlain();
        tokens.push({ type: "strong", text: line.slice(i + 2, endBold) });
        i = endBold + 2;
        continue;
      }
    }

    // Emphasis *...*
    if (ch === "*" && lastStar > i + 1) {
      const endEm = line.indexOf("*", i + 1);
      if (endEm !== -1 && endEm > i + 1) {
        flushPlain();
        tokens.push({ type: "em", text: line.slice(i + 1, endEm) });
        i = endEm + 1;
        continue;
      }
    }

    // Emphasis _..._ respecting CommonMark intraword underscore boundaries (preserves snake_case identifiers & URLs)
    if (
      ch === "_" &&
      validCloseUnders.length > 0 &&
      !isWordCharAt(line, i - 1) &&
      line.charAt(i + 1) !== "_"
    ) {
      while (
        closeUnderPtr < validCloseUnders.length &&
        (validCloseUnders[closeUnderPtr] ?? -1) <= i + 1
      ) {
        closeUnderPtr += 1;
      }
      const endEm = validCloseUnders[closeUnderPtr];
      if (endEm !== undefined && endEm > i + 1) {
        flushPlain();
        tokens.push({ type: "em", text: line.slice(i + 1, endEm) });
        i = endEm + 1;
        continue;
      }
    }

    plainBuffer += ch;
    i += 1;
  }

  flushPlain();
  return tokens;
}

export function parseSafeMarkdown(
  input: string,
  maxLength = MAX_MARKDOWN_LENGTH,
): SafeMarkdownBlock[] {
  if (!Number.isSafeInteger(maxLength) || maxLength < 0 || maxLength > MAX_MARKDOWN_LENGTH) {
    throw new RangeError(`maxLength must be a safe integer between 0 and ${MAX_MARKDOWN_LENGTH}.`);
  }
  if (maxLength === 0) {
    return [];
  }

  const bounded = input.slice(0, maxLength).replaceAll("\r\n", "\n").replaceAll("\r", "\n");
  const lines = bounded.split("\n");
  const blocks: SafeMarkdownBlock[] = [];

  let idx = 0;
  while (idx < lines.length) {
    const line = lines.at(idx) ?? "";
    const trimmed = line.trim();

    if (trimmed.length === 0) {
      idx += 1;
      continue;
    }

    // Fenced code block
    if (trimmed.startsWith("```")) {
      const rawLang = trimmed.slice(3).trim();
      const language = SAFE_LANG_RE.test(rawLang) ? rawLang.toLowerCase() : "";
      const codeLines: string[] = [];
      idx += 1;
      while (idx < lines.length) {
        const cur = lines.at(idx) ?? "";
        if (cur.trim().startsWith("```")) {
          idx += 1;
          break;
        }
        codeLines.push(cur);
        idx += 1;
      }
      blocks.push({ type: "code_block", language, code: codeLines.join("\n") });
      continue;
    }

    // Heading (# through ###### followed strictly by ASCII space)
    const headingMatch = HEADING_LINE_RE.exec(line);
    if (headingMatch) {
      const level = (headingMatch.at(1)?.length ?? 1) as 1 | 2 | 3 | 4 | 5 | 6;
      const body = (headingMatch.at(2) ?? "").trim();
      blocks.push({
        type: "heading",
        level,
        tokens: parseInlineTokens(body),
      });
      idx += 1;
      continue;
    }

    // Blockquote
    if (trimmed.startsWith("> ")) {
      const quoteLines: string[] = [];
      while (idx < lines.length) {
        const cur = (lines.at(idx) ?? "").trim();
        if (!cur.startsWith("> ")) {
          break;
        }
        quoteLines.push(cur.slice(2));
        idx += 1;
      }
      blocks.push({ type: "blockquote", tokens: parseInlineTokens(quoteLines.join(" ")) });
      continue;
    }

    // Unordered list
    if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
      const items: SafeInlineToken[][] = [];
      while (idx < lines.length) {
        const cur = (lines.at(idx) ?? "").trim();
        if (!cur.startsWith("- ") && !cur.startsWith("* ")) {
          break;
        }
        items.push(parseInlineTokens(cur.slice(2).trim()));
        idx += 1;
      }
      blocks.push({ type: "list", items });
      continue;
    }

    // Paragraph (strictly shares HEADING_LINE_RE + guaranteed forward progress)
    const paraLines: string[] = [];
    while (idx < lines.length) {
      const cur = lines.at(idx) ?? "";
      const curTrim = cur.trim();
      const isSpecialBlock =
        curTrim.length === 0 ||
        curTrim.startsWith("```") ||
        curTrim.startsWith("> ") ||
        curTrim.startsWith("- ") ||
        curTrim.startsWith("* ") ||
        HEADING_LINE_RE.test(cur);
      if (isSpecialBlock) {
        if (paraLines.length === 0) {
          paraLines.push(curTrim);
          idx += 1;
        }
        break;
      }
      paraLines.push(curTrim);
      idx += 1;
    }
    blocks.push({ type: "paragraph", tokens: parseInlineTokens(paraLines.join(" ")) });
  }

  return blocks;
}

function renderInlineToken(token: SafeInlineToken): string {
  switch (token.type) {
    case "text":
      return escapeHtml(token.text);
    case "code":
      return `<code>${escapeHtml(token.text)}</code>`;
    case "strong":
      return `<strong>${escapeHtml(token.text)}</strong>`;
    case "em":
      return `<em>${escapeHtml(token.text)}</em>`;
    case "link": {
      const href =
        token.href.endsWith("/") && token.href.split("/").length === 4
          ? token.href.slice(0, -1)
          : token.href;
      return `<a href="${escapeHtml(href)}" rel="noopener noreferrer nofollow">${escapeHtml(token.label)}</a>`;
    }
  }
}

function renderInlineTokensHtml(tokens: readonly SafeInlineToken[]): string {
  return tokens.map(renderInlineToken).join("");
}

function renderBlockHtml(block: SafeMarkdownBlock): string {
  switch (block.type) {
    case "heading":
      return `<h${block.level}>${renderInlineTokensHtml(block.tokens)}</h${block.level}>`;
    case "paragraph":
      return `<p>${renderInlineTokensHtml(block.tokens)}</p>`;
    case "code_block":
      return `<pre><code data-lang="${escapeHtml(block.language)}">${escapeHtml(block.code)}</code></pre>`;
    case "blockquote":
      return `<blockquote>${renderInlineTokensHtml(block.tokens)}</blockquote>`;
    case "list":
      return `<ul>${block.items.map((item) => `<li>${renderInlineTokensHtml(item)}</li>`).join("")}</ul>`;
  }
}

export function renderSafeMarkdownToHtml(input: string, maxLength = MAX_MARKDOWN_LENGTH): string {
  const blocks = parseSafeMarkdown(input, maxLength);
  return blocks.map(renderBlockHtml).join("\n");
}
