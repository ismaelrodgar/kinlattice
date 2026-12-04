// Builds the single-file app.
//   dist/index.html      offline file for GitHub: strict Content-Security-Policy (no network at all), fonts embedded
//   docs/index.html      identical copy served by GitHub Pages (https://ismaelrodgar.github.io/kinlattice/)
//   build/artifact.html  same page without the CSP meta tag, for hosts that add their own policy
import { build } from 'esbuild';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';

const r = await build({ entryPoints: ['src/app.js'], bundle: true, minify: true, format: 'iife', target: 'es2020', write: false, legalComments: 'none' });
const js = r.outputFiles[0].text.replace(/<\/script/gi, '<\\/script').replace(/<!--/g, '<\\!--');
if (/\beval\s*\(|new Function\s*\(/.test(js)) throw new Error('eval or new Function found in the bundle');
if (js.includes('<script')) throw new Error('unexpected <script inside the bundle');

const font = (pkg, file, family, weight) => `@font-face{font-family:"${family}";font-style:normal;font-weight:${weight};font-display:swap;src:url(data:font/woff2;base64,${readFileSync(`node_modules/${pkg}/files/${file}`).toString('base64')}) format("woff2")}`;
const fonts = [
  ...[400, 500, 600, 700].map((w) => font('@fontsource/inter', `inter-latin-${w}-normal.woff2`, 'Inter', w)),
  ...[500, 700].map((w) => font('@fontsource/space-grotesk', `space-grotesk-latin-${w}-normal.woff2`, 'Space Grotesk', w)),
].join('\n');

const html = readFileSync('template.html', 'utf8').replace('/*FONTS*/', () => fonts).replace('/*BUNDLE*/', () => js);
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
if (scripts.length !== 3) throw new Error('expected 3 inline scripts, found ' + scripts.length);
const hashes = scripts.map((s) => `'sha256-${createHash('sha256').update(s, 'utf8').digest('base64')}'`);
const csp = [
  "default-src 'none'", `script-src ${hashes.join(' ')}`, "style-src 'unsafe-inline'", 'img-src data: blob:', 'font-src data:',
  "connect-src 'none'", "media-src 'none'", "object-src 'none'", "frame-src 'none'", "worker-src 'none'", "manifest-src 'none'", "base-uri 'none'", "form-action 'none'",
].join('; ');
mkdirSync('dist', { recursive: true }); mkdirSync('build', { recursive: true });
const offline = html.replace('<!--CSP-->', `<meta http-equiv="Content-Security-Policy" content="${csp}">`);
writeFileSync('dist/index.html', offline);
mkdirSync('docs', { recursive: true }); writeFileSync('docs/index.html', offline); writeFileSync('docs/.nojekyll', ''); // GitHub Pages copy
writeFileSync('build/artifact.html', html.replace('<!--CSP-->\n', ''));
console.log('dist/index.html', (html.length / 1024).toFixed(0), 'KB; script', (js.length / 1024).toFixed(0), 'KB; CSP with', hashes.length, 'script hashes');
