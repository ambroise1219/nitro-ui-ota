import { describe, expect, test } from 'bun:test'
import { canonicalJson } from '../src/canonical'

describe('strict canonical JSON', () => {
  test('sorts object keys recursively using code-unit ordering', () => {
    expect(canonicalJson({ z: 1, a: { y: 2, x: 1 } })).toBe('{"a":{"x":1,"y":2},"z":1}')
    expect(canonicalJson({ '\uE000': 1, '😀': 2 })).toBe('{"😀":2,"":1}')
  })

  test('uses ECMAScript JSON number serialization and normalizes negative zero', () => {
    expect(canonicalJson({ negativeZero: -0, small: 1e-7, large: 1e30 })).toBe(
      '{"large":1e+30,"negativeZero":0,"small":1e-7}',
    )
  })

  test('rejects undefined, functions, symbols, non-finite numbers and sparse arrays', () => {
    expect(() => canonicalJson({ missing: undefined })).toThrow('non-JSON value')
    expect(() => canonicalJson({ callback: () => true })).toThrow('non-JSON value')
    expect(() => canonicalJson(Symbol('value'))).toThrow('non-JSON value')
    expect(() => canonicalJson({ value: Number.NaN })).toThrow('non-finite number')
    const sparse = new Array(2)
    expect(() => canonicalJson(sparse)).toThrow('sparse arrays')
  })

  test('rejects class instances, accessors, cycles and lone surrogates', () => {
    expect(() => canonicalJson(new Date())).toThrow('plain objects')
    const accessor = Object.defineProperty({}, 'value', { enumerable: true, get: () => 1 })
    expect(() => canonicalJson(accessor)).toThrow('data properties')
    const cyclic: Record<string, unknown> = {}
    cyclic.self = cyclic
    expect(() => canonicalJson(cyclic)).toThrow('cycle')
    expect(() => canonicalJson('\ud800')).toThrow('lone surrogate')
  })
})
