import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';
export default defineConfig({
  worker: { format: 'es' as const },
  build: { target: 'es2022' },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'rsa-small-roots-python-kit.zip', prefix: 'rsa-small-roots-python-kit' }),
  ],
 base: '/crypto-lab-rsa-small-roots/', test: { include: ['src/**/*.test.ts'], testTimeout: 60000 } });
