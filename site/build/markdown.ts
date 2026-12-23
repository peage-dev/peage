import { Marked, Renderer, type Tokens } from 'marked'
import { createHighlighter } from 'shiki'

export interface Section {
  id: string
  isSubsection: boolean
  titleHtml: string
}

const codeTheme = 'github-dark'

const highlighter = await createHighlighter({
  themes: [codeTheme],
  langs: ['ts', 'go', 'http', 'json', 'sh'],
})

function highlightCode(code: string, language: string | undefined): string {
  const isLoaded = language !== undefined && highlighter.getLoadedLanguages().includes(language)
  return highlighter.codeToHtml(code, { lang: isLoaded ? language : 'text', theme: codeTheme })
}

// The same ids as GitHub gives headings, so the links between sections of a
// document work in both places.
function headingId(headingText: string): string {
  return headingText
    .toLowerCase()
    .replace(/[^\p{Letter}\p{Number}\s_-]/gu, '')
    .trim()
    .replace(/\s/g, '-')
}

// The spec links to docs/assets, which the site serves at its root.
const docsAssetsPath = '../assets/'

function siteUrl(href: string): string {
  return href.startsWith(docsAssetsPath) ? `/${href.slice(docsAssetsPath.length)}` : href
}

function escapeAttribute(value: string): string {
  return value.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;')
}

const defaultRenderer = new Renderer()

const markdown = new Marked({
  renderer: {
    table(table) {
      defaultRenderer.parser = this.parser
      return `<div class="table-scroll">${defaultRenderer.table(table)}</div>\n`
    },
    image(image) {
      return `<img src="${escapeAttribute(siteUrl(image.href))}" alt="${escapeAttribute(image.text)}" />`
    },
    heading(heading) {
      const id = headingId(heading.text)
      const content = this.parser.parseInline(heading.tokens)
      return `<h${heading.depth} id="${id}">${content}</h${heading.depth}>\n`
    },
    code(code) {
      return highlightCode(code.text, code.lang)
    },
  },
})

function isSectionHeading(token: Tokens.Generic): token is Tokens.Heading {
  return token.type === 'heading' && (token.depth === 2 || token.depth === 3)
}

export function renderMarkdown(source: string): string {
  return markdown.parse(source, { async: false })
}

export function listSections(source: string): Section[] {
  return markdown
    .lexer(source)
    .filter(isSectionHeading)
    .map((heading) => ({
      id: headingId(heading.text),
      isSubsection: heading.depth === 3,
      titleHtml: markdown.parseInline(heading.text, { async: false }),
    }))
}
