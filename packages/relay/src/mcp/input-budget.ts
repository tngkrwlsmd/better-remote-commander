/**
 * Bound structural validation work before the MCP SDK sees a parsed JSON body.
 * Large strings remain subject to the existing byte budgets, not this count.
 */
export const MAX_MCP_INPUT_ELEMENTS = 100_000;
export const MAX_MCP_INPUT_DEPTH = 64;

export function mcpInputWithinBudget(value: unknown): boolean {
  const stack: Array<{value: object; depth: number}> = [];
  if (value !== null && typeof value === 'object') stack.push({value, depth: 0});
  let count = 0;
  while (stack.length) {
    const {value: node, depth} = stack.pop()!;
    if (depth > MAX_MCP_INPUT_DEPTH) return false;
    // Reject wide arrays from their length before enumerating any elements.
    if (Array.isArray(node)) {
      count += node.length;
      if (count > MAX_MCP_INPUT_ELEMENTS) return false;
      for (const child of node) {
        if (child !== null && typeof child === 'object') {
          if (depth >= MAX_MCP_INPUT_DEPTH) return false;
          stack.push({value: child, depth: depth + 1});
        }
      }
      continue;
    }
    // JSON.parse produces ordinary objects and dense arrays. Count each
    // member once and stop before accumulating an unbounded work queue.
    for (const key in node) {
      if (!Object.prototype.hasOwnProperty.call(node, key)) continue;
      if (++count > MAX_MCP_INPUT_ELEMENTS) return false;
      const child = (node as Record<string, unknown>)[key];
      if (child !== null && typeof child === 'object') {
        if (depth >= MAX_MCP_INPUT_DEPTH) return false;
        stack.push({value: child, depth: depth + 1});
      }
    }
  }
  return true;
}
