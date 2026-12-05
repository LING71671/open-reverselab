// Publish only the canonical validator's declared KB snapshot. No installs,
// network access or package hooks: Python shares the desktop/MCP v1 contract.
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const defaultSiteRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const generator = path.resolve(defaultSiteRoot, '..', 'scripts', 'misc', 'gen_vitepress_sidebar.py')

export function ensureKnowledge({ siteRoot = defaultSiteRoot, kbSource = path.resolve(siteRoot, '..', 'kb'), python = process.env.PYTHON || 'python' } = {}) {
  const result = spawnSync(python, [generator, '--sync-kb', '--kb-source', kbSource, '--site-root', siteRoot], {
    stdio: 'inherit',
    windowsHide: true,
  })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error('Knowledge validation/publication failed; no unvalidated copy fallback is allowed')
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) ensureKnowledge()
