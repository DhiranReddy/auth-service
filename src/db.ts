import pg from 'pg';

if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required');

export const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 10 });

export async function query<T extends pg.QueryResultRow = any>(sql: string, params: unknown[] = []) {
  return (await pool.query<T>(sql, params)).rows;
}

export async function one<T extends pg.QueryResultRow = any>(sql: string, params: unknown[] = []) {
  return (await query<T>(sql, params))[0] as T | undefined;
}

export type User = {
  id: string;
  email: string;
  email_verified: boolean;
  password_hash: string | null;
  name: string | null;
  avatar_url: string | null;
  created_at: Date;
};

export type Project = { id: string; name: string; redirect_urls: string[]; created_at: Date };
