#!/usr/bin/env node
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  formatHelpText,
  main,
  parseCliArgs,
  runAgentMode,
  runChannelMode,
  runDemoMode
} from './open-channels.mjs';

export { formatHelpText, parseCliArgs, runAgentMode, runChannelMode, runDemoMode };

const isEntrypoint = (() => {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return fileURLToPath(import.meta.url) === process.argv[1];
  }
})();
if (isEntrypoint) {
  main().catch((err) => {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  });
}
