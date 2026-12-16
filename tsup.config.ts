import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    'ui/index': 'src/ui/index.ts',
  },
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  sourcemap: true,
  splitting: true,
  minify: false,
  target: 'es2022',
  banner: {
    js: "'use client';",
  },
  external: ['react', 'react-dom', 'react/jsx-runtime', '@authrim/web', '@authrim/core'],
});
