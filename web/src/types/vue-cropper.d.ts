/**
 * vue-cropper 类型补丁。
 *
 * 为什么不直接 `import { VueCropper } from 'vue-cropper'`：
 * 包自带的 `typings` 指向 `lib/typings/index.d.ts`，它会 import `lib/index.ts` →
 * `lib/vue-cropper.vue`，在 `moduleResolution: bundler` 下 vue-tsc 找不到那个 .vue 的
 * 声明，直接报 TS7016（且错误在 node_modules 里的 .ts 文件中，skipLibCheck 盖不住）。
 *
 * 这里改成显式引用包内的 ESM 产物（`dist/vue-cropper.es.js`），并只用环境声明给出
 * 本项目实际用到的 prop 类型 —— 运行时仍是同一个包，只是绕开了坏的 typings。
 */
declare module 'vue-cropper/dist/vue-cropper.es.js' {
  import type { App, DefineComponent } from 'vue';

  export interface VueCropperProps {
    /** 待裁剪图片，支持 URL / base64 */
    img?: string;
    /** 打开时自动生成裁剪框 */
    autoCrop?: boolean;
    /** 固定裁剪框宽高比 */
    fixed?: boolean;
    /** 固定比例，例如 [1, 1] */
    fixedNumber?: [number, number];
    /** 是否允许拖动裁剪框 */
    canMove?: boolean;
    /** 是否允许滚轮缩放图片 */
    canScale?: boolean;
    /** 输出图尺寸倍率 */
    outputSize?: number;
    /** 输出格式：jpeg / png / webp */
    outputType?: string;
  }

  export const VueCropper: DefineComponent<VueCropperProps>;

  const install: (app: App) => void;
  export default install;
}
