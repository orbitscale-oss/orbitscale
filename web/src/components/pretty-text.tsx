import { memo, useMemo } from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { cn } from "@/lib/utils";
import { parsePrettyText } from "@/lib/pretty-text";

const REMARK_PLUGINS = [remarkGfm];

type JsonToken = { text: string; className: string };

function tokenizeJSON(text: string): JsonToken[] {
  const tokens: JsonToken[] = [];
  const tokenRe = /("(?:\\.|[^"\\])*")(\s*:)?|(-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)|\b(true|false|null)\b/g;
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = tokenRe.exec(text))) {
    if (match.index > cursor) {
      tokens.push({ text: text.slice(cursor, match.index), className: "text-muted-2" });
    }
    if (match[1]) {
      if (match[2]) tokens.push({ text: match[1] + match[2], className: "text-[#7dd3fc]" });
      else tokens.push({ text: match[1], className: "text-[#a5d6a7]" });
    } else if (match[3]) {
      tokens.push({ text: match[3], className: "text-[#f6c177]" });
    } else {
      tokens.push({ text: match[0], className: "text-[#c4a7e7]" });
    }
    cursor = tokenRe.lastIndex;
  }
  if (cursor < text.length) tokens.push({ text: text.slice(cursor), className: "text-muted-2" });
  return tokens;
}

const markdownPatterns = [
  /```/,
  /(^|\n)\s{0,3}#{1,6}\s+\S/,
  /(^|\n)\s*[-*+]\s+\S/,
  /(^|\n)\s*\d+[.)]\s+\S/,
  /\*\*[^*\n]+\*\*/,
  /(^|[^`])`[^`\n]+`/,
  /\[[^\]\n]+\]\([^)\n]+\)/,
  /(^|\n)\s*>\s+\S/,
  /(^|\n)\s*\|.+\|\s*\n\s*\|?[\s:-]+\|/,
  /(^|\n)\s*(?:---+|\*\*\*+)\s*($|\n)/,
];

function looksLikeMarkdown(text: string): boolean {
  return markdownPatterns.some((pattern) => pattern.test(text));
}

const markdownComponents: Components = {
  h1: ({ node, ...props }) => <h1 className="mb-1.5 mt-3 text-[14px] font-semibold leading-snug text-foreground first:mt-0" {...props} />,
  h2: ({ node, ...props }) => <h2 className="mb-1.5 mt-3 text-[13px] font-semibold leading-snug text-foreground first:mt-0" {...props} />,
  h3: ({ node, ...props }) => <h3 className="mb-1 mt-2.5 text-[12.5px] font-semibold leading-snug text-foreground first:mt-0" {...props} />,
  h4: ({ node, ...props }) => <h4 className="mb-1 mt-2 text-[12px] font-semibold leading-snug text-foreground first:mt-0" {...props} />,
  p: ({ node, ...props }) => <p className="my-1.5 whitespace-pre-wrap break-words leading-relaxed first:mt-0 last:mb-0" {...props} />,
  ul: ({ node, ...props }) => <ul className="my-1.5 list-disc space-y-0.5 pl-5 marker:text-muted-2" {...props} />,
  ol: ({ node, ...props }) => <ol className="my-1.5 list-decimal space-y-0.5 pl-5 marker:text-muted-2" {...props} />,
  li: ({ node, ...props }) => <li className="pl-0.5 leading-relaxed" {...props} />,
  strong: ({ node, ...props }) => <strong className="font-semibold text-foreground" {...props} />,
  em: ({ node, ...props }) => <em className="italic text-foreground/90" {...props} />,
  a: ({ node, ...props }) => <a className="break-words text-[#008efa] underline underline-offset-2" target="_blank" rel="noreferrer" {...props} />,
  blockquote: ({ node, ...props }) => <blockquote className="my-1.5 border-l-2 border-border-strong pl-3 text-muted" {...props} />,
  hr: ({ node, ...props }) => <hr className="my-2.5 border-border" {...props} />,
  pre: ({ node, ...props }) => (
    <div className="my-2 max-w-full overflow-hidden rounded-[8px] border border-border/80 bg-background/70">
      <pre className="max-h-[560px] max-w-full overflow-auto whitespace-pre p-3 font-mono text-[11px] leading-[1.55] text-foreground/90" {...props} />
    </div>
  ),
  code: ({ node, ...props }) => (
    <code className="break-words rounded-[4px] border border-border/70 bg-panel-2 px-1 py-0.5 font-mono text-[10.5px] text-foreground" {...props} />
  ),
  table: ({ node, ...props }) => (
    <div className="my-2 w-full overflow-x-auto rounded-[8px] border border-border">
      <table className="w-full border-collapse text-[11px] leading-relaxed" {...props} />
    </div>
  ),
  th: ({ node, ...props }) => <th className="border-b border-r border-border bg-panel-2 px-2 py-1 text-left font-medium last:border-r-0" {...props} />,
  td: ({ node, ...props }) => <td className="border-b border-r border-border px-2 py-1 align-top last:border-r-0" {...props} />,
};

function MarkdownBlock({ text, className }: { text: string; className?: string }) {
  return (
    <div className={cn(
      "min-w-0 max-w-full break-words text-[12px] [&_pre_code]:whitespace-pre [&_pre_code]:rounded-none [&_pre_code]:border-0 [&_pre_code]:bg-transparent [&_pre_code]:p-0 [&_pre_code]:text-[11px]",
      className,
    )}>
      <ReactMarkdown remarkPlugins={REMARK_PLUGINS} components={markdownComponents}>
        {text}
      </ReactMarkdown>
    </div>
  );
}

function JsonBlock({ value }: { value: unknown }) {
  const text = useMemo(() => {
    try { return JSON.stringify(value, null, 2) ?? String(value); } catch { return String(value); }
  }, [value]);
  const tokens = useMemo(() => tokenizeJSON(text), [text]);
  return (
    <pre className="max-w-full overflow-x-auto whitespace-pre rounded-[8px] border border-border/70 bg-background/55 p-2.5 font-mono text-[11px] leading-relaxed text-muted">
      {tokens.map((token, index) => <span key={index} className={token.className}>{token.text}</span>)}
    </pre>
  );
}

function CodeBlock({ code, label }: { code: string; label?: string }) {
  const normalized = code.replace(/\r\n/g, "\n");
  return (
    <div className="min-w-0 max-w-full overflow-hidden rounded-[8px] border border-border/80 bg-background/70">
      {label && (
        <div className="border-b border-border/60 bg-panel-2/40 px-2.5 py-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-muted-2">
          {label}
        </div>
      )}
      <pre className="max-h-[560px] max-w-full overflow-auto whitespace-pre p-3 font-mono text-[11px] leading-[1.55] text-foreground/90">
        {normalized}
      </pre>
    </div>
  );
}

function FieldValue({ value }: { value: unknown }) {
  if (typeof value === "string") {
    return <span className="break-words font-mono text-[11px] text-foreground">{value}</span>;
  }
  if (typeof value === "number" || typeof value === "boolean" || value === null) {
    return <span className="font-mono text-[11px] text-foreground">{String(value)}</span>;
  }
  return <JsonBlock value={value} />;
}

/** Renders console text with parsed JSON, readable command/code blocks, and JSON coloring. */
export const ConsoleRichText = memo(function ConsoleRichText({ text, className }: { text: string; className?: string }) {
  const parsed = useMemo(() => parsePrettyText(text), [text]);
  if (parsed.kind === "text") {
    if (looksLikeMarkdown(parsed.text)) return <MarkdownBlock text={parsed.text} className={className} />;
    return <div className={cn("whitespace-pre-wrap break-words text-[12px] leading-relaxed", className)}>{parsed.text}</div>;
  }
  if (parsed.kind === "json") {
    return <JsonBlock value={parsed.value} />;
  }
  if (parsed.kind === "code") {
    return (
      <div className="min-w-0 space-y-2">
        {parsed.blocks.map((block, index) => (
          <CodeBlock key={index} code={block.code} label={block.label} />
        ))}
      </div>
    );
  }
  return (
    <div className="min-w-0 space-y-2">
      {parsed.blocks.map((block, index) => (
        block.kind === "code" ? (
          <CodeBlock key={index} code={block.code} label={block.label} />
        ) : (
          <div key={index} className="flex flex-wrap items-baseline gap-x-2 gap-y-1 text-[11px]">
            <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-muted-2">{block.key}</span>
            <FieldValue value={block.value} />
          </div>
        )
      ))}
    </div>
  );
});
