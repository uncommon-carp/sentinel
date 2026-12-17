import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import SwaggerParser from '@apidevtools/swagger-parser';
import YAML from 'yaml';
import type { OpenAPI } from 'openapi-types';
import type { LoadedApiSpec } from './types.js';

function parseUrl(input: string): URL | null {
  try {
    return new URL(input);
  } catch {
    return null;
  }
}

/**
 * Only http(s) sources are fetched. Anything else is a filesystem path, which
 * matters on Windows: `new URL('C:\\specs\\api.json')` parses successfully
 * with protocol `c:`, so a bare "is it a URL?" check misroutes absolute
 * Windows paths to fetch().
 */
export function isRemoteSpec(source: string): boolean {
  const url = parseUrl(source);
  return url !== null && (url.protocol === 'http:' || url.protocol === 'https:');
}

async function readText(source: string): Promise<string> {
  if (isRemoteSpec(source)) {
    const res = await fetch(source);
    if (!res.ok) throw new Error(`Failed to fetch OpenAPI spec: ${res.status} ${res.statusText}`);
    return await res.text();
  }

  // file: URLs are read from disk; fetch() doesn't support them.
  if (parseUrl(source)?.protocol === 'file:') {
    return fs.readFileSync(fileURLToPath(source), 'utf-8');
  }

  const p = path.resolve(process.cwd(), source);
  return fs.readFileSync(p, 'utf-8');
}

function parseSpecText(text: string, source: string): unknown {
  // Try JSON first, then YAML
  try {
    return JSON.parse(text);
  } catch {
    try {
      return YAML.parse(text);
    } catch {
      throw new Error(`Failed to parse OpenAPI spec as JSON or YAML: ${source}`);
    }
  }
}

function extractEndpoints(spec: Record<string, unknown>): { method: string; path: string }[] {
  const paths = spec?.paths;
  if (!paths || typeof paths !== 'object') return [];

  const out: { method: string; path: string }[] = [];
  for (const [p, methods] of Object.entries(paths)) {
    if (!methods || typeof methods !== 'object') continue;

    for (const [m, op] of Object.entries(methods as Record<string, unknown>)) {
      // Ignore non-operation keys
      const method = m.toLowerCase();
      if (!['get', 'post', 'put', 'patch', 'delete', 'head', 'options'].includes(method)) continue;
      if (!op || typeof op !== 'object') continue;

      out.push({ method, path: p });
    }
  }

  return out;
}

/**
 * Loads, validates, and dereferences an OpenAPI/Swagger spec, then extracts endpoints.
 * Returns a normalized structure suitable for suites.
 */
export async function loadOpenApi(source: string): Promise<LoadedApiSpec> {
  const text = await readText(source);
  const raw = parseSpecText(text, source);

  // Validate + dereference ($ref) for suite-friendly consumption.
  const deref = (await SwaggerParser.dereference(raw as OpenAPI.Document)) as Record<
    string,
    unknown
  >;
  const endpoints = extractEndpoints(deref);

  return { source, spec: deref, endpoints };
}
