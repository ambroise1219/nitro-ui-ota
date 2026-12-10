import { createHash } from 'node:crypto'

function assertWellFormedUnicode(value: string, label: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index)
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1)
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new Error(`Canonical JSON cannot contain a lone surrogate in ${label}.`)
      }
      index += 1
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new Error(`Canonical JSON cannot contain a lone surrogate in ${label}.`)
    }
  }
}

function normalizeValue(value: unknown, ancestors: WeakSet<object>, label: string): unknown {
  if (value === null || typeof value === 'boolean') return value
  if (typeof value === 'string') {
    assertWellFormedUnicode(value, label)
    return value
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error(`Canonical JSON cannot contain a non-finite number in ${label}.`)
    return value
  }
  if (typeof value !== 'object' || value === undefined) {
    throw new Error(`Canonical JSON contains a non-JSON value in ${label}.`)
  }
  if (ancestors.has(value)) throw new Error(`Canonical JSON cannot contain a cycle at ${label}.`)
  ancestors.add(value)

  try {
    if (Array.isArray(value)) {
      if (Object.getOwnPropertySymbols(value).length > 0) {
        throw new Error(`Canonical JSON cannot contain symbol properties in ${label}.`)
      }
      for (const key of Reflect.ownKeys(value)) {
        if (key === 'length') continue
        if (typeof key !== 'string' || !/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= value.length) {
          throw new Error(`Canonical JSON cannot contain extra array properties in ${label}.`)
        }
        const descriptor = Object.getOwnPropertyDescriptor(value, key)
        if (!descriptor?.enumerable || !('value' in descriptor)) {
          throw new Error(`Canonical JSON arrays must contain enumerable data properties in ${label}.`)
        }
      }
      const normalized: unknown[] = []
      Object.setPrototypeOf(normalized, null)
      for (let index = 0; index < value.length; index += 1) {
        if (!Object.prototype.hasOwnProperty.call(value, index)) {
          throw new Error(`Canonical JSON cannot contain sparse arrays in ${label}.`)
        }
        normalized[index] = normalizeValue(value[index], ancestors, `${label}[${index}]`)
      }
      return normalized
    }

    const prototype = Object.getPrototypeOf(value)
    if (prototype !== Object.prototype && prototype !== null) {
      throw new Error(`Canonical JSON only accepts plain objects in ${label}.`)
    }
    if (Object.getOwnPropertySymbols(value).length > 0) {
      throw new Error(`Canonical JSON cannot contain symbol properties in ${label}.`)
    }

    const record = value as Record<string, unknown>
    const keys = Reflect.ownKeys(record)
    for (const key of keys) {
      if (typeof key !== 'string') throw new Error(`Canonical JSON cannot contain symbol keys in ${label}.`)
      assertWellFormedUnicode(key, `${label} property name`)
      const descriptor = Object.getOwnPropertyDescriptor(record, key)
      if (!descriptor?.enumerable || !('value' in descriptor)) {
        throw new Error(`Canonical JSON objects must contain enumerable data properties in ${label}.${key}.`)
      }
    }

    const normalized: Record<string, unknown> = Object.create(null) as Record<string, unknown>
    for (const key of (keys as string[]).sort()) {
      normalized[key] = normalizeValue(record[key], ancestors, `${label}.${key}`)
    }
    return normalized
  } finally {
    ancestors.delete(value)
  }
}

function sortValue(value: unknown): unknown {
  return normalizeValue(value, new WeakSet<object>(), '$')
}

export function canonicalJson(value: unknown): string {
  const serialized = JSON.stringify(sortValue(value))
  if (serialized === undefined) throw new Error('Canonical JSON input is not serializable.')
  return serialized
}

export function prettyCanonicalJson(value: unknown): string {
  return `${JSON.stringify(sortValue(value), null, 2)}\n`
}

export function sha256(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex')
}

export function sha256Ref(value: string | Uint8Array): string {
  return `sha256:${sha256(value)}`
}
