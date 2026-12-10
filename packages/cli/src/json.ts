export function parseJsonUniqueKeys(source: string): unknown {
  const objectKeys: Array<Set<string>> = [];
  let index = 0;

  while (index < source.length) {
    const character = source[index];
    if (character === "\"") {
      const start = index;
      index += 1;
      while (index < source.length) {
        if (source[index] === "\\") {
          index += 2;
          continue;
        }
        if (source[index] === "\"") {
          index += 1;
          break;
        }
        index += 1;
      }

      const token = source.slice(start, index);
      let next = index;
      while (next < source.length && /[ \t\r\n]/.test(source[next] ?? "")) next += 1;
      if (source[next] === ":" && objectKeys.length > 0) {
        try {
          const key = JSON.parse(token) as unknown;
          if (typeof key === "string") {
            const current = objectKeys[objectKeys.length - 1]!;
            if (current.has(key)) throw new SyntaxError("JSON object contains a duplicate key.");
            current.add(key);
          }
        } catch (error) {
          if (error instanceof SyntaxError && error.message === "JSON object contains a duplicate key.") throw error;
        }
      }
      continue;
    }

    if (character === "{") objectKeys.push(new Set<string>());
    else if (character === "}") objectKeys.pop();
    index += 1;
  }

  return JSON.parse(source) as unknown;
}
