export type ChatBlock =
  | { type: 'paragraph'; text: string }
  | { type: 'unordered'; items: string[] }
  | { type: 'ordered'; items: string[] };

export function parseChatBlocks(text: string): ChatBlock[] {
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  const blocks: ChatBlock[] = [];

  for (let index = 0; index < lines.length; ) {
    const line = lines[index].trim();
    if (!line) {
      index += 1;
      continue;
    }

    if (line.startsWith('- ')) {
      const items: string[] = [];
      while (index < lines.length) {
        const item = lines[index].trim();
        if (!item.startsWith('- ')) break;
        items.push(item.slice(2).trim());
        index += 1;
      }
      blocks.push({ type: 'unordered', items });
      continue;
    }

    if (/^\d+\.\s/.test(line)) {
      const items: string[] = [];
      while (index < lines.length) {
        const item = lines[index].trim();
        const match = item.match(/^\d+\.\s(.+)$/);
        if (!match) break;
        items.push(match[1]);
        index += 1;
      }
      blocks.push({ type: 'ordered', items });
      continue;
    }

    blocks.push({ type: 'paragraph', text: line });
    index += 1;
  }

  return blocks;
}
