import { fileURLToPath, URL } from 'node:url';

import vue from '@vitejs/plugin-vue';
import vueJsx from '@vitejs/plugin-vue-jsx';
import { defineConfig, loadEnv } from 'vite';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const proxyTarget = env.VITE_PROXY_TARGET || 'http://localhost:5195';
  const isDev = mode === 'development';
  const proxy = {
    '/api': { changeOrigin: true, target: proxyTarget, ws: true },
    '/cas': { changeOrigin: true, target: proxyTarget, ws: true },
    '/.well-known': { changeOrigin: true, target: proxyTarget, ws: true },
  };

  return {
    base: env.VITE_BASE || '/',
    plugins: [vue(), vueJsx()],
    resolve: {
      alias: {
        '@': fileURLToPath(new URL('./src', import.meta.url)),
      },
    },
    define: {
      __VUE_PROD_DEVTOOLS__: false,
    },
    server: {
      host: '0.0.0.0',
      port: Number(env.VITE_PORT || 5889),
      proxy: isDev ? proxy : undefined,
    },
    // 生产构建预览也走同样的代理，便于用真实后端验证 dist 产物
    preview: {
      host: '0.0.0.0',
      port: Number(env.VITE_PREVIEW_PORT || 5890),
      proxy,
    },
    build: {
      outDir: 'dist',
      assetsDir: 'assets',
      sourcemap: false,
      chunkSizeWarningLimit: 2000,
      reportCompressedSize: false,
      rollupOptions: {
        output: {
          manualChunks(id: string) {
            if (!id.includes('node_modules')) return;
            // naive-ui 不单独收成一个 chunk：否则登录页（公开页）会被迫下载全站用到的
            // 所有 naive 组件（~1.1MB）。交给 rollup 按使用方拆分后，登录页只带自己用到的部分。
            if (id.includes('naive-ui')) return;
            // 二维码库只在公开收银台展示二维码时按需加载，不能并入首屏公共 vendor。
            if (id.includes('/qrcode/') || id.includes('/dijkstrajs/')) return;
            if (
              id.includes('/vue/')
              || id.includes('vue-router')
              || id.includes('pinia')
              || id.includes('vue-i18n')
            ) {
              return 'vue';
            }
            if (
              id.includes('axios')
              || id.includes('dayjs')
              || id.includes('@vueuse')
              || id.includes('@iconify')
            ) {
              return 'vendor';
            }
            return 'vendor';
          },
        },
      },
    },
  };
});
