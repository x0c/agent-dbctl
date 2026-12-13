import fs from 'node:fs/promises'
import path from 'node:path'
import { promisify } from 'node:util'
import zlib from 'node:zlib'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

const brotliCompress = promisify(zlib.brotliCompress)
const zstdCompress = promisify(zlib.zstdCompress)
const COMPRESSIBLE_EXT = /\.(?:html|js|mjs|css|svg|json|txt|xml|webmanifest)$/i
const PRECOMPRESS_MIN_BYTES = 1024
const PRECOMPRESS_MAX_QUALITY_BYTES = 256 * 1024

function precompressAssets(): Plugin {
  let outDir = 'dist'
  return {
    name: 'precompress-assets',
    apply: 'build',
    configResolved(config) {
      outDir = path.resolve(config.root, config.build.outDir)
    },
    async closeBundle() {
      const files: string[] = []
      async function walk(dir: string) {
        for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
          const full = path.join(dir, entry.name)
          if (entry.isDirectory()) await walk(full)
          else if (entry.isFile() && COMPRESSIBLE_EXT.test(entry.name)) files.push(full)
        }
      }
      await walk(outDir)
      await Promise.all(
        files.map(async (file) => {
          const raw = await fs.readFile(file)
          if (raw.byteLength < PRECOMPRESS_MIN_BYTES) return
          const highQuality = raw.byteLength <= PRECOMPRESS_MAX_QUALITY_BYTES
          const [br, zst] = await Promise.all([
            brotliCompress(raw, {
              params: {
                [zlib.constants.BROTLI_PARAM_QUALITY]: highQuality ? 11 : 6,
                [zlib.constants.BROTLI_PARAM_MODE]: zlib.constants.BROTLI_MODE_TEXT,
                [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.byteLength,
              },
            }),
            zstdCompress(raw, {
              params: { [zlib.constants.ZSTD_c_compressionLevel]: highQuality ? 19 : 9 },
            }),
          ])
          const writes: Promise<void>[] = []
          if (br.byteLength < raw.byteLength) writes.push(fs.writeFile(`${file}.br`, br))
          if (zst.byteLength < raw.byteLength) writes.push(fs.writeFile(`${file}.zst`, zst))
          await Promise.all(writes)
        }),
      )
    },
  }
}

const backend = process.env.AGENT_DBCTL_WEB_ORIGIN ?? 'http://127.0.0.1:8080'

export default defineConfig({
  base: '/',
  plugins: [react(), tailwindcss(), precompressAssets()],
  resolve: {
    alias: { '@': path.resolve(import.meta.dirname, './src') },
  },
  build: {
    outDir: path.resolve(import.meta.dirname, '../internal/webui/dist'),
    emptyOutDir: true,
    target: 'es2022',
    cssMinify: 'lightningcss',
    sourcemap: false,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'react-vendor',
              test: /node_modules[/\\](?:react|react-dom|scheduler)[/\\]/,
              priority: 30,
            },
            {
              name: 'icons-vendor',
              test: /node_modules[/\\]lucide-react[/\\]/,
              priority: 20,
            },
            {
              name: 'ui-vendor',
              test: /node_modules[/\\]@x0c[/\\]/,
              priority: 15,
            },
          ],
        },
      },
    },
  },
  server: {
    port: 5176,
    proxy: {
      '/api': { target: backend, changeOrigin: false },
      '/healthz': { target: backend, changeOrigin: false },
    },
  },
})
