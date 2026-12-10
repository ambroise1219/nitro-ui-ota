import canonicalizeModule from "canonicalize";

// canonicalize 2.x exports a CommonJS function; a static import also lets
// Node-targeted bundlers include it rather than resolving it at runtime.
const canonicalize = canonicalizeModule as unknown as (input: unknown) => string | undefined;

export type JsonPrimitive = null | boolean | number | string;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

function assertUnicodeScalarString(value: string, label: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);

    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new TypeError(`${label} contains an unpaired UTF-16 surrogate`);
      }
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw new TypeError(`${label} contains an unpaired UTF-16 surrogate`);
    }
  }
}

function assertJsonValue(value: unknown, seen: WeakSet<object>): asserts value is JsonValue {
  if (value === null || typeof value === "boolean") return;

  if (typeof value === "string") {
    assertUnicodeScalarString(value, "JSON string");
    return;
  }

  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("JSON numbers must be finite IEEE-754 values");
    }
    return;
  }

  if (typeof value !== "object") {
    throw new TypeError("Payload contains a value that is not valid JSON");
  }

  if (seen.has(value)) throw new TypeError("Payload contains a circular reference");
  seen.add(value);

  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) {
      throw new TypeError("JSON arrays must be ordinary arrays");
    }

    for (const key of Reflect.ownKeys(value)) {
      if (typeof key === "symbol") throw new TypeError("JSON arrays cannot contain symbol keys");
      if (key === "length") continue;

      const index = Number(key);
      if (!Number.isInteger(index) || index < 0 || index >= value.length || String(index) !== key) {
        throw new TypeError("JSON arrays cannot contain custom properties");
      }

      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor?.enumerable || !("value" in descriptor)) {
        throw new TypeError("JSON arrays cannot contain accessors or hidden properties");
      }
    }

    for (let index = 0; index < value.length; index += 1) {
      if (!Object.hasOwn(value, index)) throw new TypeError("JSON arrays cannot contain sparse entries");
      assertJsonValue(value[index], seen);
    }
  } else {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("JSON objects must be plain objects");
    }

    for (const key of Reflect.ownKeys(value)) {
      if (typeof key === "symbol") throw new TypeError("JSON objects cannot contain symbol keys");
      assertUnicodeScalarString(key, "JSON object key");

      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor?.enumerable || !("value" in descriptor)) {
        throw new TypeError("JSON objects cannot contain accessors or hidden properties");
      }

      assertJsonValue(descriptor.value, seen);
    }
  }

  seen.delete(value);
}

function toCanonicalInput(value: JsonValue): JsonValue {
  if (Array.isArray(value)) {
    const safeArray: unknown[] = new Array(value.length);
    Object.setPrototypeOf(safeArray, null);

    for (let index = 0; index < value.length; index += 1) {
      safeArray[index] = toCanonicalInput(value[index]!);
    }

    Object.defineProperties(safeArray, {
      toJSON: { value: undefined },
      reduce: {
        value: (
          callback: (accumulator: unknown, currentValue: unknown, currentIndex: number, array: unknown[]) => unknown,
          initialValue: unknown,
        ) => {
          let accumulator = initialValue;
          for (let index = 0; index < safeArray.length; index += 1) {
            accumulator = callback(accumulator, safeArray[index], index, safeArray);
          }
          return accumulator;
        },
      },
    });

    return safeArray as JsonValue[];
  }

  if (value !== null && typeof value === "object") {
    const safeObject = Object.create(null) as Record<string, JsonValue>;
    for (const key of Object.keys(value)) {
      const descriptor = Object.getOwnPropertyDescriptor(value, key)!;
      safeObject[key] = toCanonicalInput(descriptor.value as JsonValue);
    }
    return safeObject;
  }

  return value;
}

/** Serialize an I-JSON-compatible value using RFC 8785 JSON Canonicalization Scheme. */
export function canonicalizeJson(value: unknown): Buffer {
  assertJsonValue(value, new WeakSet<object>());

  const serialized = canonicalize(toCanonicalInput(value));
  if (typeof serialized !== "string") {
    throw new TypeError("Payload cannot be represented as canonical JSON");
  }

  return Buffer.from(serialized, "utf8");
}
