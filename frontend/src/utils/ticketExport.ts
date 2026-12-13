export function buildContainmentMarkdown(
  steps: string[],
  checkedSteps: Set<number>,
): string {
  return steps
    .map((step, index) => `- [${checkedSteps.has(index) ? 'x' : ' '}] ${step}`)
    .join('\n');
}

export function buildTicketMarkdownWithChecklist(
  markdown: string,
  steps: string[],
  checkedSteps: Set<number>,
): string {
  const checklist = buildContainmentMarkdown(steps, checkedSteps);
  const section = '## Containment & Remediation Steps';
  const index = markdown.indexOf(section);
  if (index === -1) return `${markdown}\n\n${section}\n${checklist}`;
  return `${markdown.slice(0, index + section.length)}\n${checklist}`;
}
