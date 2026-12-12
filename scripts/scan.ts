import { homedir } from 'node:os';
import { join } from 'node:path';
import { formatReport, scanPaths } from '../src/scan.js';

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) {
  console.log('usage: npm run scan -- [--summary] [path …]   (default: ~/.claude/projects; --summary prints counts per provider only)');
  process.exit(0);
}
const paths = args.filter((arg) => !arg.startsWith('--'));
const roots = paths.length ? paths : [join(process.env.CLAUDE_CONFIG_DIR ?? join(homedir(), '.claude'), 'projects')];
try {
  const result = await scanPaths(roots);
  process.stdout.write(formatReport(result, { summary: args.includes('--summary') }));
  process.exitCode = result.hits.length ? 1 : 0;
} catch (error) {
  console.error(`latchkey scan: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 2;
}
