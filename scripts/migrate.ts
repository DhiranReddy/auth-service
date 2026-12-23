import { readFileSync } from 'node:fs';
import { pool } from '../src/db.ts';

await pool.query(readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));
console.log('schema applied');
await pool.end();
