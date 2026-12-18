import { defineConfig } from 'vite'

import { pageDirectives } from './build/pageDirectives.ts'

const siteDirectory = import.meta.dirname

export default defineConfig({
  root: siteDirectory,
  publicDir: '../docs/assets',
  plugins: [pageDirectives(siteDirectory)],
  build: {
    rolldownOptions: {
      input: ['index.html', 'protocol/index.html'],
    },
  },
})
