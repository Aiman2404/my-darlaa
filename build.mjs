// Encrypts private/content.mjs (+ images) into data.bin with the login password.
// Usage: node build.mjs <password>
import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';

const pass = process.argv[2];
if (!pass) { console.error('usage: node build.mjs <password>'); process.exit(1); }

const content = (await import('./private/content.mjs')).default;
const inline = (v) => {
  if (typeof v === 'string' && v.startsWith('img:')) {
    const b = readFileSync(new URL('./private/img/' + v.slice(4), import.meta.url));
    return 'data:image/jpeg;base64,' + b.toString('base64');
  }
  if (Array.isArray(v)) return v.map(inline);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, inline(x)]));
  return v;
};
const json = JSON.stringify(inline(content));

const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 150000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(json)));
const out = new Uint8Array(16 + 12 + ct.length);
out.set(salt, 0); out.set(iv, 16); out.set(ct, 28);
writeFileSync(new URL('./data.bin', import.meta.url), out);
console.log('data.bin', out.length, 'bytes');
