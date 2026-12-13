import type { ReactNode } from 'react';
import { parseChatBlocks } from '../utils/chatMarkdown';

const MITRE_RE = /^T\d{4}(?:\.\d{3})?$|^TA\d{4}$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?$/;
const CRIT_RE = /^(?:CRITICAL|P1)$/i;
const HIGH_RE = /^(?:HIGH|P2)$/i;

const PLAIN_TOKEN_SPLIT_RE =
  /(\bT\d{4}(?:\.\d{3})?\b|\bTA\d{4}\b|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b|\b(?:CRITICAL|HIGH|MEDIUM|LOW)\b|\b\d+(?:[.,]\d+)?%|\b\d{2}:\d{2}:\d{2}Z\b|\bINC-[A-Z0-9-]+\b|\bTRIAGE-[A-Z0-9-]+\b)/g;

function classifyCodeStyle(token: string): string {
  const clean = token.trim();
  if (MITRE_RE.test(clean)) {
    return 'border-amber-500/60 bg-amber-950/50 text-amber-300 font-bold';
  }
  if (IPV4_RE.test(clean)) {
    return 'border-rose-500/60 bg-rose-950/50 text-rose-300 font-bold';
  }
  if (CRIT_RE.test(clean)) {
    return 'border-red-500 bg-red-500/20 text-red-300 font-bold';
  }
  if (HIGH_RE.test(clean)) {
    return 'border-amber-500 bg-amber-500/20 text-amber-300 font-bold';
  }
  return 'border-cyan-500/50 bg-cyan-950/40 text-cyan-300';
}

function renderPlainTokens(text: string, keyPrefix: string): ReactNode[] {
  return text
    .split(PLAIN_TOKEN_SPLIT_RE)
    .filter(Boolean)
    .map((chunk, idx) => {
      const key = `${keyPrefix}-${idx}`;
      if (MITRE_RE.test(chunk)) {
        return (
          <span
            key={key}
            className="border border-amber-500/50 bg-amber-950/40 px-1 py-0.5 font-bold text-amber-300"
          >
            {chunk}
          </span>
        );
      }
      if (IPV4_RE.test(chunk)) {
        return (
          <span
            key={key}
            className="border border-rose-500/50 bg-rose-950/40 px-1 py-0.5 font-bold text-rose-300"
          >
            {chunk}
          </span>
        );
      }
      if (chunk === 'CRITICAL') {
        return (
          <span
            key={key}
            className="border border-red-500 bg-red-500/20 px-1 py-0.5 font-bold text-red-300"
          >
            {chunk}
          </span>
        );
      }
      if (chunk === 'HIGH') {
        return (
          <span
            key={key}
            className="border border-amber-500 bg-amber-500/20 px-1 py-0.5 font-bold text-amber-300"
          >
            {chunk}
          </span>
        );
      }
      if (chunk === 'MEDIUM') {
        return (
          <span key={key} className="font-bold text-cyan-300">
            {chunk}
          </span>
        );
      }
      if (chunk === 'LOW') {
        return (
          <span key={key} className="font-bold text-neutral-300">
            {chunk}
          </span>
        );
      }
      if (chunk.endsWith('%')) {
        return (
          <span key={key} className="font-bold text-emerald-400">
            {chunk}
          </span>
        );
      }
      if (/^\d{2}:\d{2}:\d{2}Z$/.test(chunk)) {
        return (
          <span key={key} className="text-amber-200">
            {chunk}
          </span>
        );
      }
      if (/^(?:INC|TRIAGE)-[A-Z0-9-]+$/.test(chunk)) {
        return (
          <span key={key} className="font-bold text-cyan-300">
            {chunk}
          </span>
        );
      }
      return <span key={key}>{chunk}</span>;
    });
}

function renderInline(text: string): ReactNode[] {
  return text
    .split(/(\*\*[^*]+\*\*|`[^`]+`)/g)
    .filter(Boolean)
    .map((part, index) => {
      if (part.startsWith('**') && part.endsWith('**')) {
        const inner = part.slice(2, -2);
        return (
          <strong key={index} className="font-bold text-emerald-300">
            {renderPlainTokens(inner, `b-${index}`)}
          </strong>
        );
      }
      if (part.startsWith('`') && part.endsWith('`')) {
        const inner = part.slice(1, -1);
        return (
          <code
            key={index}
            className={`border px-1.5 py-0.5 font-mono text-[12px] ${classifyCodeStyle(inner)}`}
          >
            {inner}
          </code>
        );
      }
      return <span key={index}>{renderPlainTokens(part, `t-${index}`)}</span>;
    });
}

export function ChatMarkdown({ text }: { text: string }) {
  return (
    <div className="space-y-2">
      {parseChatBlocks(text).map((block, index) => {
        if (block.type === 'unordered') {
          return (
            <ul key={index} className="list-disc space-y-1.5 pl-5 marker:text-cyan-400">
              {block.items.map((item, itemIndex) => (
                <li key={itemIndex}>{renderInline(item)}</li>
              ))}
            </ul>
          );
        }
        if (block.type === 'ordered') {
          return (
            <ol
              key={index}
              className="list-decimal space-y-1.5 pl-5 marker:font-bold marker:text-emerald-400"
            >
              {block.items.map((item, itemIndex) => (
                <li key={itemIndex}>{renderInline(item)}</li>
              ))}
            </ol>
          );
        }
        return <p key={index}>{renderInline(block.text)}</p>;
      })}
    </div>
  );
}
