export interface Env {
  databaseUrl: string;
  masterKey: Buffer;
  sessionSecret: string;
  adminSetupToken: string;
  publicUrl: string;
  googleClientId: string | null;
  googleClientSecret: string | null;
}

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

export function readEnv(): Env {
  const masterKey = Buffer.from(required('MASTER_KEY'), 'base64');
  if (masterKey.length !== 32) throw new Error('MASTER_KEY must be 32 bytes, base64');
  return {
    databaseUrl: required('DATABASE_URL'),
    masterKey,
    sessionSecret: required('SESSION_SECRET'),
    adminSetupToken: required('ADMIN_SETUP_TOKEN'),
    publicUrl: required('PUBLIC_URL').replace(/\/$/, ''),
    googleClientId: process.env.GOOGLE_CLIENT_ID || null,
    googleClientSecret: process.env.GOOGLE_CLIENT_SECRET || null,
  };
}
