// Generate English includes only for pages in the validated public KB index.
// Run after ensure-kb.mjs; reject changed copies before writing any stubs.
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, rmdirSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const defaultSiteRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)))

export function generateEnglishStubs(siteRoot = defaultSiteRoot) {
  const kbDir = path.join(siteRoot, 'kb')
  const enKbDir = path.join(siteRoot, 'en', 'kb')
  const index = JSON.parse(readFileSync(path.join(siteRoot, 'public', 'knowledge-index.json'), 'utf8'))
  if (index.protocol !== 'open-reverselab.site-knowledge/v1' || !Array.isArray(index.files) || !index.fileHashes) {
    throw new Error('Validated knowledge index required — run scripts/ensure-kb.mjs first')
  }
  const sourceFiles = new Set()
  for (const rel of index.files) {
    if (typeof rel !== 'string' || rel.split('/').some(part => !part || part === '.' || part === '..') || /[\\:<>"|?*]/.test(rel)) {
      throw new Error('Non-relative knowledge index path')
    }
    const digest = createHash('sha256').update(readFileSync(path.join(kbDir, rel))).digest('hex')
    if (digest !== index.fileHashes[rel]) throw new Error(`Published knowledge digest mismatch: ${rel}`)
    if (rel.endsWith('.md')) sourceFiles.add(rel)
  }

  let written = 0
  for (const rel of sourceFiles) {
    const stubPath = path.join(enKbDir, rel)
    mkdirSync(path.dirname(stubPath), { recursive: true })
    const include = `<!-- @include: @/kb/${rel} -->\n`
    if (!existsSync(stubPath) || readFileSync(stubPath, 'utf8') !== include) {
      writeFileSync(stubPath, include, 'utf-8')
      written++
    }
  }

  // Remove stale and undeclared includes, not just files deleted from site/kb.
  let removed = 0
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) {
        walk(full)
        if (readdirSync(full).length === 0) rmdirSync(full)
      } else {
        const rel = path.relative(enKbDir, full).split(path.sep).join('/')
        if (!sourceFiles.has(rel)) {
          rmSync(full, { force: true })
          removed++
        }
      }
    }
  }
  if (existsSync(enKbDir)) walk(enKbDir)
  console.log(`en/kb stubs: ${sourceFiles.size} files (${written} written, ${removed} removed)`)
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) generateEnglishStubs()
