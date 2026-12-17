import { describe, it, expect } from 'vitest';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { isRemoteSpec, loadOpenApi } from '../src/openapi/load.js';
import { classifyOpenApiError } from '../src/cli/commands/scan.js';

describe('openapi/load', () => {
  it('loads a local spec and extracts endpoints', async () => {
    const source = path.resolve('test/fixtures/openapi.min.json');
    const loaded = await loadOpenApi(source);

    expect(loaded.source).toBe(source);
    expect(Array.isArray(loaded.endpoints)).toBe(true);

    // Exact set (order doesn't matter)
    const set = new Set(loaded.endpoints.map((e) => `${e.method} ${e.path}`));

    expect(set.has('get /')).toBe(true);
    expect(set.has('get /users/{id}')).toBe(true);
    expect(set.has('delete /users/{id}')).toBe(true);
    expect(set.has('head /health')).toBe(true);
  });

  it('throws a readable error for invalid spec input', async () => {
    const source = path.resolve('test/fixtures/openapi.invalid.txt');
    await expect(loadOpenApi(source)).rejects.toThrow(/Failed to parse OpenAPI spec/i);
  });

  it('loads a spec from a file: URL', async () => {
    const source = pathToFileURL(path.resolve('test/fixtures/openapi.min.json')).href;
    const loaded = await loadOpenApi(source);
    expect(loaded.endpoints.length).toBeGreaterThan(0);
  });
});

describe('isRemoteSpec', () => {
  it.each(['http://api.example/openapi.json', 'https://api.example/openapi.yaml'])(
    'treats %s as remote',
    (source) => {
      expect(isRemoteSpec(source)).toBe(true);
    }
  );

  it.each([
    'C:\\specs\\api.json', // parses as a URL with protocol "c:"
    'C:/specs/api.json',
    'd:\\api.yaml',
    '/home/user/api.json',
    './openapi.json',
    'openapi.json',
    'file:///C:/specs/api.json'
  ])('treats %s as local', (source) => {
    expect(isRemoteSpec(source)).toBe(false);
  });
});

describe('classifyOpenApiError', () => {
  it('handles ENOENT', () => {
    const err = Object.assign(new Error('ENOENT: no such file'), { code: 'ENOENT' });
    expect(classifyOpenApiError('/tmp/missing.json', err)).toMatch(
      /OpenAPI spec not found: '\/tmp\/missing.json'/
    );
  });

  it('handles fetch failure', () => {
    const err = new Error('Failed to fetch OpenAPI spec: 404 Not Found');
    expect(classifyOpenApiError('http://x/openapi.json', err)).toMatch(
      /Failed to fetch OpenAPI spec: 404/
    );
  });

  it('handles parse failure', () => {
    const err = new Error('Failed to parse OpenAPI spec as JSON or YAML: spec.yaml');
    expect(classifyOpenApiError('spec.yaml', err)).toMatch(
      /Failed to parse OpenAPI spec as JSON or YAML/
    );
  });

  it('catches SwaggerParser or unknown errors', () => {
    const err = new Error('Circular $ref detected');
    expect(classifyOpenApiError('spec.json', err)).toMatch(
      /OpenAPI spec could not be loaded: Circular \$ref/
    );
  });

  it('appends degradation notice to all cases', () => {
    const err = Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
    expect(classifyOpenApiError('x.json', err)).toMatch(
      /endpoint selection and injection suite will be skipped/
    );
  });
});
