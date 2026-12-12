import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { Credential } from './types.js';

const IV_BYTES = 12;

export function encryptCredential(credential: Credential, masterKey: Buffer): string {
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', masterKey, iv);
  const body = Buffer.concat([cipher.update(JSON.stringify(credential), 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), body].map((part) => part.toString('base64')).join('.');
}

export function decryptCredential(sealed: string, masterKey: Buffer): Credential {
  const [iv, tag, body] = sealed.split('.').map((part) => Buffer.from(part, 'base64'));
  if (!iv || !tag || !body) throw new Error('malformed credential');
  const decipher = createDecipheriv('aes-256-gcm', masterKey, iv);
  decipher.setAuthTag(tag);
  return JSON.parse(Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8')) as Credential;
}

export function sha256(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

export function newClientKey(clientId: string): { key: string; hash: string } {
  const secret = randomBytes(32).toString('base64url');
  return { key: `lk_${clientId}_${secret}`, hash: sha256(secret) };
}

export function parseClientKey(header: string | undefined): { clientId: string; secret: string } | null {
  const match = /^Bearer lk_([a-z0-9-]{1,40})_([A-Za-z0-9_-]{43})$/.exec(header ?? '');
  return match ? { clientId: match[1]!, secret: match[2]! } : null;
}

export function hashMatches(secret: string, hash: string): boolean {
  const actual = Buffer.from(sha256(secret), 'hex');
  const expected = Buffer.from(hash, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}
