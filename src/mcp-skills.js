import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const MCP_SKILLS_EXTENSION_ID = 'io.modelcontextprotocol/skills';
export const DEFAULT_SKILLS_TTL_MS = 300000;
export const DEFAULT_SKILLS_CACHE_SCOPE = 'public';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SKILLS_DIR = path.resolve(__dirname, '..', 'mcp-skills');
const SKILL_NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

const MIME_BY_EXT = {
  '.md': 'text/markdown',
  '.txt': 'text/plain',
  '.json': 'application/json',
  '.yaml': 'application/yaml',
  '.yml': 'application/yaml',
  '.js': 'text/javascript',
  '.mjs': 'text/javascript',
  '.ts': 'text/typescript',
  '.py': 'text/x-python',
  '.sh': 'text/x-shellscript',
  '.html': 'text/html',
  '.css': 'text/css',
  '.svg': 'image/svg+xml'
};

/**
 * Minimal strict YAML frontmatter parser tailored to Agent Skills (SEP-2640).
 * Ensures the JSON frontmatter object returned in `skills/list` & `skills/get`
 * matches `SKILL.md` field-for-field.
 */
export function parseSkillFrontmatter(markdownText) {
  const normalized = markdownText.replace(/\r\n/g, '\n');
  if (!normalized.startsWith('---\n')) {
    throw new Error('SKILL.md must start with YAML frontmatter (---).');
  }
  const endIdx = normalized.indexOf('\n---\n', 4);
  const altEndIdx = normalized.endsWith('\n---') ? normalized.length - 4 : -1;
  const closeIdx = endIdx !== -1 ? endIdx : altEndIdx;
  if (closeIdx === -1) {
    throw new Error('SKILL.md YAML frontmatter is missing closing --- delimiter.');
  }
  const yamlBlock = normalized.slice(4, closeIdx);
  const lines = yamlBlock.split('\n');
  const frontmatter = {};

  let i = 0;
  while (i < lines.length) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      i += 1;
      continue;
    }
    const kv = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(rawLine);
    if (!kv) {
      i += 1;
      continue;
    }
    const key = kv[1];
    let val = kv[2].trim();

    if (val === '' && i + 1 < lines.length && /^\s+-\s+/.test(lines[i + 1])) {
      const list = [];
      i += 1;
      while (i < lines.length && /^\s+-\s+(.*)$/.test(lines[i])) {
        const m = /^\s+-\s+(.*)$/.exec(lines[i]);
        list.push(parseYamlScalar(m[1].trim()));
        i += 1;
      }
      frontmatter[key] = list;
      continue;
    }

    frontmatter[key] = parseYamlScalar(val);
    i += 1;
  }

  return frontmatter;
}

function parseYamlScalar(raw) {
  if (!raw) return '';
  if ((raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'"))) {
    if (raw.startsWith('"')) {
      try {
        return JSON.parse(raw);
      } catch {
        return raw.slice(1, -1);
      }
    }
    return raw.slice(1, -1).replace(/''/g, "'");
  }
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  if (raw === 'null') return null;
  if (/^-?\d+(?:\.\d+)?$/.test(raw)) return Number(raw);
  return raw;
}

/**
 * SEP-2640 Skills over MCP (`io.modelcontextprotocol/skills`) registry.
 * Loads skill directories from disk, computes exact UTF-8 SHA-256 digests and sizes,
 * and serves `skills/list`, `skills/get`, `resources/read`, and `resources/directory/read`.
 */
export class McpSkillsRegistry {
  constructor({
    skillsDir = DEFAULT_SKILLS_DIR,
    namespace = 'openboardroom',
    ttlMs = DEFAULT_SKILLS_TTL_MS,
    cacheScope = DEFAULT_SKILLS_CACHE_SCOPE
  } = {}) {
    this.skillsDir = skillsDir;
    this.namespace = namespace;
    this.ttlMs = ttlMs;
    this.cacheScope = cacheScope;
    this.skillsByUri = new Map(); // skill://openboardroom/<name>/SKILL.md -> entry
    this.filesByUri = new Map(); // skill://openboardroom/<name>/... -> { uri, mimeType, text, blob, size, digest }
    this.directoriesByUri = new Map(); // skill://openboardroom[/...] -> [{ uri, name, mimeType }]
    this.reload();
  }

  reload() {
    this.skillsByUri.clear();
    this.filesByUri.clear();
    this.directoriesByUri.clear();

    const rootDirUri = `skill://${this.namespace}`;
    const rootChildren = [];

    if (!fs.existsSync(this.skillsDir)) {
      this.directoriesByUri.set(rootDirUri, []);
      return;
    }

    const entries = fs.readdirSync(this.skillsDir, { withFileTypes: true })
      .filter((d) => d.isDirectory() && !d.name.startsWith('.'))
      .sort((a, b) => a.name.localeCompare(b.name));

    for (const dir of entries) {
      const folderName = dir.name;
      const absSkillDir = path.join(this.skillsDir, folderName);
      const skillMdPath = path.join(absSkillDir, 'SKILL.md');
      if (!fs.existsSync(skillMdPath)) continue;

      const skillMdText = fs.readFileSync(skillMdPath, 'utf8');
      const frontmatter = parseSkillFrontmatter(skillMdText);
      const declaredName = String(frontmatter.name || '');

      if (
        !declaredName ||
        declaredName !== folderName ||
        declaredName.length > 64 ||
        declaredName === 'anthropic-skills' ||
        !SKILL_NAME_RE.test(declaredName)
      ) {
        throw new Error(`Invalid skill name '${declaredName}' in ${skillMdPath} (must match folder '${folderName}').`);
      }
      if (!frontmatter.description || typeof frontmatter.description !== 'string') {
        throw new Error(`Skill '${declaredName}' must declare a string description in SKILL.md frontmatter.`);
      }

      const skillRootUri = `${rootDirUri}/${folderName}`;
      const skillMdUri = `${skillRootUri}/SKILL.md`;
      const manifestResources = [];

      const walk = (absDir, relDir) => {
        const dirUri = relDir ? `${skillRootUri}/${relDir}` : skillRootUri;
        const dirents = fs.readdirSync(absDir, { withFileTypes: true })
          .filter((e) => !e.name.startsWith('.'))
          .sort((a, b) => a.name.localeCompare(b.name));

        const children = [];
        for (const dirent of dirents) {
          const absChild = path.join(absDir, dirent.name);
          const relChild = relDir ? `${relDir}/${dirent.name}` : dirent.name;
          const childUri = `${skillRootUri}/${relChild}`;

          if (dirent.isDirectory()) {
            children.push({
              uri: childUri,
              name: dirent.name,
              mimeType: 'inode/directory'
            });
            walk(absChild, relChild);
          } else if (dirent.isFile()) {
            const buf = fs.readFileSync(absChild);
            const ext = path.extname(dirent.name).toLowerCase();
            const mimeType = MIME_BY_EXT[ext] || 'application/octet-stream';
            const isText = mimeType.startsWith('text/') || mimeType === 'application/json' || mimeType === 'application/yaml' || mimeType === 'image/svg+xml';
            const digest = `sha256:${crypto.createHash('sha256').update(buf).digest('hex')}`;
            const size = buf.byteLength;

            this.filesByUri.set(childUri, {
              uri: childUri,
              mimeType,
              ...(isText ? { text: buf.toString('utf8') } : { blob: buf.toString('base64') }),
              size,
              digest
            });

            manifestResources.push({ uri: childUri, digest, size });
            children.push({ uri: childUri, name: dirent.name, mimeType });
          }
        }
        this.directoriesByUri.set(dirUri, children);
      };

      walk(absSkillDir, '');

      // Keep SKILL.md first in manifest for clean human readability
      manifestResources.sort((a, b) => {
        if (a.uri === skillMdUri) return -1;
        if (b.uri === skillMdUri) return 1;
        return a.uri.localeCompare(b.uri);
      });

      this.skillsByUri.set(skillMdUri, {
        uri: skillMdUri,
        frontmatter,
        resources: manifestResources
      });

      rootChildren.push({
        uri: skillRootUri,
        name: folderName,
        mimeType: 'inode/directory'
      });
    }

    this.directoriesByUri.set(rootDirUri, rootChildren);
  }

  listSkills({ cursor = null, pageSize = 50 } = {}) {
    const all = Array.from(this.skillsByUri.values());
    let start = 0;
    if (cursor !== null && cursor !== undefined) {
      const parsed = Number(cursor);
      if (!Number.isInteger(parsed) || parsed < 0) return null;
      start = parsed;
    }
    const page = all.slice(start, start + pageSize);
    const nextCursor = start + page.length < all.length ? String(start + page.length) : undefined;
    return {
      resultType: 'complete',
      skills: page,
      ...(nextCursor ? { nextCursor } : {}),
      ttlMs: this.ttlMs,
      cacheScope: this.cacheScope
    };
  }

  getSkill(uri) {
    if (!uri || typeof uri !== 'string') return null;
    const skill = this.skillsByUri.get(uri);
    if (!skill) return null;
    return {
      resultType: 'complete',
      skill,
      ttlMs: this.ttlMs,
      cacheScope: this.cacheScope
    };
  }

  readSkillResource(uri) {
    if (!uri || typeof uri !== 'string') return null;
    const file = this.filesByUri.get(uri);
    if (!file) return null;
    const contentItem = {
      uri: file.uri,
      mimeType: file.mimeType,
      ...(file.text !== undefined ? { text: file.text } : { blob: file.blob })
    };
    return {
      resultType: 'complete',
      contents: [contentItem],
      ttlMs: this.ttlMs,
      cacheScope: this.cacheScope
    };
  }

  listSkillFileResources() {
    const out = [];
    for (const file of this.filesByUri.values()) {
      const skillEntry = this.skillsByUri.get(file.uri);
      const segments = file.uri.split('/');
      const fallbackName = segments[segments.length - 1] || file.uri;
      out.push({
        uri: file.uri,
        name: skillEntry?.frontmatter?.name || fallbackName,
        ...(skillEntry?.frontmatter?.description ? { description: skillEntry.frontmatter.description } : {}),
        mimeType: file.mimeType,
        size: file.size
      });
    }
    return out;
  }

  readDirectory(uri, { cursor = null, pageSize = 100 } = {}) {
    // SEP-2640: directory URIs MUST NOT have a trailing slash
    if (!uri || typeof uri !== 'string' || uri.endsWith('/')) return null;
    const children = this.directoriesByUri.get(uri);
    if (!children) return null;

    let start = 0;
    if (cursor !== null && cursor !== undefined) {
      const parsed = Number(cursor);
      if (!Number.isInteger(parsed) || parsed < 0) return null;
      start = parsed;
    }
    const page = children.slice(start, start + pageSize);
    const nextCursor = start + page.length < children.length ? String(start + page.length) : undefined;
    return {
      resultType: 'complete',
      resources: page,
      ...(nextCursor ? { nextCursor } : {}),
      ttlMs: this.ttlMs,
      cacheScope: this.cacheScope
    };
  }
}

export const defaultSkillsRegistry = new McpSkillsRegistry();
