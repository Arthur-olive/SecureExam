'use strict';
// Build da Vercel (Build Output API v3), executado a partir da raiz do repositório:
// monta a função serverless com o app + dependências de produção, prepara o banco e copia os arquivos estáticos.
const { execSync } = require('node:child_process');
const fs = require('node:fs');

const out = '.vercel/output';
const fn = `${out}/functions/api/index.func`;
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(fn, { recursive: true });

for (const item of ['src', 'db', 'scripts', 'certs', 'public', 'package.json']) fs.cpSync(item, `${fn}/${item}`, { recursive: true });

// A demonstração usa STORAGE_DRIVER=db: o SDK da AWS (carregado só no driver s3) não é instalado.
const pkgFile = `${fn}/package.json`;
const pkg = JSON.parse(fs.readFileSync(pkgFile, 'utf8'));
for (const k of Object.keys(pkg.dependencies || {})) if (k.startsWith('@aws-sdk/')) delete pkg.dependencies[k];
delete pkg.devDependencies;
fs.writeFileSync(pkgFile, JSON.stringify(pkg, null, 2));
execSync('npm install --omit=dev --no-audit --no-fund', { cwd: fn, stdio: 'inherit' });

fs.writeFileSync(`${fn}/handler.js`, "const { createApp } = require('./src/app');\nconst app = createApp();\nmodule.exports = (req, res) => app(req, res);\n");
fs.writeFileSync(`${fn}/.vc-config.json`, JSON.stringify({ runtime: 'nodejs22.x', handler: 'handler.js', launcherType: 'Nodejs', shouldAddHelpers: false, maxDuration: 30 }));
fs.cpSync('public', `${out}/static`, { recursive: true });
fs.writeFileSync(`${out}/config.json`, JSON.stringify({ version: 3, routes: [{ handle: 'filesystem' }, { src: '/api/(.*)', dest: '/api/index' }] }));

execSync('node scripts/preparar-demo.js', { cwd: fn, stdio: 'inherit', env: process.env });
console.log('[build] pronto.');
