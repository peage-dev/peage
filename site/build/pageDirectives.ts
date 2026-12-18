import type { Plugin } from 'vite'

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { listSections, renderMarkdown } from './markdown.ts'

// <!--include: path-->, <!--markdown: path--> and <!--contents: path-->,
// with paths relative to the site directory.
const directivePattern = /<!--\s*(include|markdown|contents):\s*(\S+?)\s*-->/g

function renderContents(markdownSource: string): string {
  const items = listSections(markdownSource).map((section) => {
    const className = section.isSubsection ? ' class="contents-subsection"' : ''
    return `<li${className}><a href="#${section.id}">${section.titleHtml}</a></li>`
  })
  return `<ol>${items.join('')}</ol>`
}

function renderDirective(name: string, source: string): string {
  switch (name) {
    case 'include':
      return source
    case 'markdown':
      return renderMarkdown(source)
    case 'contents':
      return renderContents(source)
    default:
      throw new Error(`Unknown page directive: ${name}`)
  }
}

export function pageDirectives(siteDirectory: string): Plugin {
  function expandDirectives(html: string): string {
    return html.replace(directivePattern, (_directive, name: string, path: string) => {
      const source = readFileSync(resolve(siteDirectory, path), 'utf8')
      return renderDirective(name, source)
    })
  }

  return {
    name: 'peage-page-directives',
    transformIndexHtml: { order: 'pre', handler: expandDirectives },
  }
}
