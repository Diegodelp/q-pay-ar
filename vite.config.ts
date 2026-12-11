import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import path from 'path';
import {defineConfig} from 'vite';

export default defineConfig(() => {
  return {
    plugins: [
      react(),
      // Sin optimizar/minificar el CSS con Lightning CSS: su binario nativo redondea distinto
      // en Windows y Linux al convertir colores, y rompería el build reproducible.
      tailwindcss({ optimize: false }),
      // Build de las apps: la CSP va dentro del HTML (en Android no hay encabezados HTTP).
      {
        name: 'qpay-app-csp',
        apply: 'build',
        transformIndexHtml(html: string) {
          if (process.env.QPAY_APP_BUILD !== '1') return html;
          const apiOrigin = new URL(process.env.VITE_QPAY_API_BASE || 'https://invalid.local').origin;
          const csp = [
            "default-src 'none'",
            "script-src 'self'",
            "style-src 'self'",
            "font-src 'self'",
            "img-src 'self' data:",
            `connect-src ${apiOrigin}`,
            "base-uri 'none'",
            "form-action 'none'",
            "object-src 'none'",
          ].join('; ');
          return html.replace('<head>', `<head>\n    <meta http-equiv="Content-Security-Policy" content="${csp}" />`);
        },
      },
      // Copies src/assets into dist/ so root-relative URLs like
      // "/src/assets/images/..." (e.g. generate_image output) still resolve
      // in production builds. Do not remove.
      {
        name: 'copy-unbundled-src-assets',
        apply: 'build',
        closeBundle(error?: Error): void {
          if (error) {
            return;
          }
          const distDir = path.resolve(__dirname, 'dist');
          const srcAssets = path.resolve(__dirname, 'src/assets');
          const distAssets = path.resolve(distDir, 'src/assets');
          if (fs.existsSync(distDir) && fs.existsSync(srcAssets)) {
            fs.cpSync(srcAssets, distAssets, {recursive: true, force: true});
          }
        },
      },
    ],
    build: {
      // Nada de recursos incrustados como data: (la CSP solo permite archivos propios).
      assetsInlineLimit: 0,
      cssMinify: false,
    },
    resolve: {
      alias: {
        '@': path.resolve(__dirname, '.'),
      },
    },
    server: {
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modify—file watching is disabled to prevent flickering during agent edits.
      hmr: process.env.DISABLE_HMR !== 'true',
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});
